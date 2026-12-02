package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

// Link is one certificate in the chain as served by the peer.
type Link struct {
	Depth      int
	Subject    string
	Issuer     string
	NotBefore  time.Time
	NotAfter   time.Time
	DNSNames   []string
	SelfSigned bool
}

// BuildLinks converts raw certificates into printable chain links, keeping
// the order in which the server presented them.
func BuildLinks(certs []*x509.Certificate) []Link {
	links := make([]Link, 0, len(certs))
	for i, cert := range certs {
		subject := cert.Subject.String()
		issuer := cert.Issuer.String()
		links = append(links, Link{
			Depth:      i,
			Subject:    subject,
			Issuer:     issuer,
			NotBefore:  cert.NotBefore,
			NotAfter:   cert.NotAfter,
			DNSNames:   append([]string(nil), cert.DNSNames...),
			SelfSigned: subject == issuer,
		})
	}
	return links
}

// Expired reports whether the link is outside its validity window at now.
func (l Link) Expired(now time.Time) bool {
	return now.Before(l.NotBefore) || now.After(l.NotAfter)
}

// DaysLeft returns whole days until NotAfter, negative once expired.
func (l Link) DaysLeft(now time.Time) int {
	return int(l.NotAfter.Sub(now).Hours() / 24)
}

// FetchChain dials addr and returns the peer chain without verifying it, so
// short-lived or self-signed endpoints can still be inspected.
func FetchChain(addr string, timeout time.Duration) ([]*x509.Certificate, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "443"
	}
	if host == "" {
		return nil, fmt.Errorf("empty host in %q", addr)
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates from %s", addr)
	}
	return state.PeerCertificates, nil
}
