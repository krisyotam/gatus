package transportsecurity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// Exercise real handshakes in memory, without listeners or persistent keys.
func TestTLSHandshakePolicy(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"peer.test"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	for _, strictServer := range []bool{false, true} {
		for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP384} {
			for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				name := group.String()
				if strictServer {
					name += "/server"
				} else {
					name += "/client"
				}
				if version == tls.VersionTLS12 {
					name += "/TLS12"
				} else {
					name += "/TLS13"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					clientConfig := TLSConfig(false)
					serverConfig := &tls.Config{MinVersion: version, MaxVersion: version, CurvePreferences: []tls.CurveID{group}}
					if strictServer {
						clientConfig, serverConfig = serverConfig, clientConfig
					}
					clientConfig.ServerName = "peer.test"
					clientConfig.RootCAs = roots
					serverConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
					left, right := memoryPipe(t)
					defer left.Close()
					defer right.Close()
					_ = left.SetDeadline(time.Now().Add(3 * time.Second))
					_ = right.SetDeadline(time.Now().Add(3 * time.Second))
					client := tls.Client(left, clientConfig)
					server := tls.Server(right, serverConfig)
					done := make(chan error, 1)
					go func() { done <- server.Handshake() }()
					clientErr := client.Handshake()
					serverErr := <-done
					wantSuccess := version == tls.VersionTLS13 && (group == tls.X25519MLKEM768 || group == tls.SecP256r1MLKEM768 || group == tls.SecP384r1MLKEM1024)
					if wantSuccess {
						if clientErr != nil || serverErr != nil {
							t.Fatalf("hybrid handshake failed: client=%v server=%v", clientErr, serverErr)
						}
						state := client.ConnectionState()
						if state.Version != tls.VersionTLS13 || state.CurveID != group || len(state.VerifiedChains) == 0 {
							t.Fatalf("unexpected authenticated negotiation: version=%x group=%v", state.Version, state.CurveID)
						}
					} else if clientErr == nil || serverErr == nil {
						t.Fatalf("weak peer accepted: client=%v server=%v", clientErr, serverErr)
					}
				})
			}
		}
	}
}

func TestHTTPClientPolicyIsolation(t *testing.T) {
	a, b := HTTPClient(), HTTPClient()
	at, bt := a.Transport.(*http.Transport), b.Transport.(*http.Transport)
	at.TLSClientConfig.CurvePreferences[0] = tls.X25519
	if bt.TLSClientConfig.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("clients share mutable policy")
	}
	if bt.TLSClientConfig.InsecureSkipVerify || bt.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("SDK TLS policy missing")
	}
	if bt.Proxy == nil || !bt.ForceAttemptHTTP2 {
		t.Fatal("standard proxy/HTTP2 behavior lost")
	}
}

// OS pipes supply stream buffering needed by TLS HelloRetryRequest and SSH
// banner exchanges. No filesystem path or listening socket is created.
type pipeConn struct{ reader, writer *os.File }

func memoryPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ar, bw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	br, aw, err := os.Pipe()
	if err != nil {
		ar.Close()
		bw.Close()
		t.Fatal(err)
	}
	return &pipeConn{ar, aw}, &pipeConn{br, bw}
}
func (c *pipeConn) Read(b []byte) (int, error)  { return c.reader.Read(b) }
func (c *pipeConn) Write(b []byte) (int, error) { return c.writer.Write(b) }
func (c *pipeConn) Close() error                { c.reader.Close(); return c.writer.Close() }
func (c *pipeConn) LocalAddr() net.Addr         { return pipeAddr{} }
func (c *pipeConn) RemoteAddr() net.Addr        { return pipeAddr{} }
func (c *pipeConn) SetDeadline(d time.Time) error {
	c.reader.SetReadDeadline(d)
	return c.writer.SetWriteDeadline(d)
}
func (c *pipeConn) SetReadDeadline(d time.Time) error  { return c.reader.SetReadDeadline(d) }
func (c *pipeConn) SetWriteDeadline(d time.Time) error { return c.writer.SetWriteDeadline(d) }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "memory" }
