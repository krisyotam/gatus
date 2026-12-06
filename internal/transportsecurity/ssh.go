package transportsecurity

import "golang.org/x/crypto/ssh"

// SSHConfig requires hybrid ML-KEM key exchange and SHA-2 MACs. Host trust
// and authentication credentials are configured separately by the caller.
func SSHConfig() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
		MACs:         []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512},
	}
}
