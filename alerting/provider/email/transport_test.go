package email

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/TwiN/gatus/v5/alerting/alert"
	"github.com/TwiN/gatus/v5/config/endpoint"
	gomail "gopkg.in/mail.v2"
)

func TestSendRejectsMissingSTARTTLS(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	left.SetDeadline(time.Now().Add(3 * time.Second))
	right.SetDeadline(time.Now().Add(3 * time.Second))
	original := gomail.NetDialTimeout
	gomail.NetDialTimeout = func(string, string, time.Duration) (net.Conn, error) { return left, nil }
	defer func() { gomail.NetDialTimeout = original }()
	done := make(chan error, 1)
	go func() {
		if _, err := io.WriteString(right, "220 relay.test ESMTP\r\n"); err != nil {
			done <- err
			return
		}
		line, err := bufio.NewReader(right).ReadString('\n')
		if err != nil {
			done <- err
			return
		}
		if !strings.HasPrefix(line, "EHLO ") {
			done <- errors.New("missing SMTP EHLO")
			return
		}
		_, err = io.WriteString(right, "250 relay.test\r\n")
		done <- err
	}()
	provider := AlertProvider{DefaultConfig: Config{From: "sender@example.test", To: "recipient@example.test", Host: "relay.test", Port: 587}}
	err := provider.Send(&endpoint.Endpoint{Name: "unit"}, &alert.Alert{}, &endpoint.Result{}, false)
	var unsupported gomail.StartTLSUnsupportedError
	if !errors.As(err, &unsupported) {
		t.Fatalf("expected mandatory STARTTLS error, got %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
