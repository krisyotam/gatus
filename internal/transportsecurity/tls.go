// Package transportsecurity defines the transport policy shared by Gatus clients and servers.
package transportsecurity

import (
	"crypto/tls"
	"net/http"
)

// TLSConfig requires TLS 1.3 and hybrid ML-KEM key exchange. Certificate
// verification remains independent from key exchange, including for monitoring
// endpoints that explicitly request insecure certificate verification.
func TLSConfig(insecure bool) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024},
		InsecureSkipVerify: insecure,
	}
}

// HTTPClient preserves the standard proxy, pooling and HTTP/2 behavior while
// applying the same TLS policy to SDK-owned HTTPS requests.
func HTTPClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = TLSConfig(false)
	return &http.Client{Transport: transport}
}
