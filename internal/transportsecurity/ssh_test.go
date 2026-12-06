package transportsecurity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"testing"
	"time"
)

func TestSSHPolicyAfterDefaults(t *testing.T) {
	config := SSHConfig()
	config.SetDefaults()
	if len(config.KeyExchanges) != 1 || config.KeyExchanges[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("nonhybrid KEX permitted: %v", config.KeyExchanges)
	}
	for _, mac := range config.MACs {
		switch mac {
		case ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512:
		default:
			t.Fatalf("non-SHA2 MAC permitted: %s", mac)
		}
	}
}

func TestSSHHandshakePolicy(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP384} {
		t.Run(group, func(t *testing.T) {
			left, right := memoryPipe(t)
			defer left.Close()
			defer right.Close()
			left.SetDeadline(time.Now().Add(3 * time.Second))
			right.SetDeadline(time.Now().Add(3 * time.Second))
			serverConfig := &ssh.ServerConfig{Config: ssh.Config{KeyExchanges: []string{group}}, NoClientAuth: true}
			serverConfig.AddHostKey(signer)
			done := make(chan error, 1)
			go func() { _, _, _, err := ssh.NewServerConn(right, serverConfig); done <- err }()
			clientConfig := &ssh.ClientConfig{Config: SSHConfig(), User: "test", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey())}
			_, _, _, clientErr := ssh.NewClientConn(left, "peer.test:22", clientConfig)
			serverErr := <-done
			if group == ssh.KeyExchangeMLKEM768X25519 {
				if clientErr != nil || serverErr != nil {
					t.Fatalf("hybrid SSH failed: %v %v", clientErr, serverErr)
				}
			} else if clientErr == nil || serverErr == nil {
				t.Fatalf("classical SSH accepted: %v %v", clientErr, serverErr)
			}
		})
	}
}
