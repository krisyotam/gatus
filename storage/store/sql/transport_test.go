package sql

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type postgresTestDialer struct {
	conn  net.Conn
	calls int
}

func (d *postgresTestDialer) Dial(string, string) (net.Conn, error) { d.calls++; return d.conn, nil }
func (d *postgresTestDialer) DialTimeout(a, b string, _ time.Duration) (net.Conn, error) {
	return d.Dial(a, b)
}

func TestPostgresRejectsPlaintextWithoutRetry(t *testing.T) {
	for _, mode := range []string{"disable", "allow", "prefer", "require", "verify-full"} {
		t.Run(mode, func(t *testing.T) {
			// Explicit fake credentials and nonexistent fixture paths prevent ambient
			// pgpass, service configuration or client credential loading in this test.
			connector, err := newPostgresConnector("host=peer.test user=test password=test-placeholder dbname=test service='' sslcert=/nonexistent-gatus-test-cert sslrootcert=system sslmode=" + mode)
			if err != nil {
				if mode != "verify-full" && strings.Contains(err.Error(), "weak sslmode") {
					return
				}
				t.Fatal(err)
			}
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			left.SetDeadline(time.Now().Add(3 * time.Second))
			right.SetDeadline(time.Now().Add(3 * time.Second))
			dialer := &postgresTestDialer{conn: left}
			connector.Dialer(dialer)
			done := make(chan error, 1)
			go func() {
				packet := make([]byte, 8)
				if _, err := io.ReadFull(right, packet); err != nil {
					done <- err
					return
				}
				if binary.BigEndian.Uint32(packet[:4]) != 8 || binary.BigEndian.Uint32(packet[4:]) != 80877103 {
					done <- io.ErrUnexpectedEOF
					return
				}
				_, err := right.Write([]byte{'N'})
				done <- err
			}()
			_, err = connector.Connect(context.Background())
			if err == nil || !strings.Contains(err.Error(), "SSL is not enabled") {
				t.Fatalf("expected TLS capability failure, got %v", err)
			}
			if dialer.calls != 1 {
				t.Fatalf("unexpected plaintext retry: %d dials", dialer.calls)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
