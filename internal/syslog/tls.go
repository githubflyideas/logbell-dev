package syslog

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// TLSAddr derives the TLS listen address from the Syslog listen address: same host, port 6514 (the RFC 5425 standard port).
func TLSAddr(syslogAddr string) string {
	host, _, err := net.SplitHostPort(syslogAddr)
	if err != nil {
		return ":6514"
	}
	return net.JoinHostPort(host, "6514")
}

// ServerTLSConfig assembles the Syslog over TLS server config: TLS 1.2+,
// with requireClient it verifies client certificates (mTLS); clientCAPEM is the trusted CA certificates (PEM, may be several).
func ServerTLSConfig(cert tls.Certificate, clientCAPEM string, requireClient bool) (*tls.Config, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if requireClient {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(clientCAPEM)) {
			return nil, fmt.Errorf("invalid client CA certificate: paste a PEM CA certificate (starting with -----BEGIN CERTIFICATE-----)")
		}
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = pool
	} else if strings.TrimSpace(clientCAPEM) != "" {
		// CA given but enforcement off: request a certificate but do not reject those without one; take the identity if available
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(clientCAPEM)) {
			cfg.ClientAuth = tls.VerifyClientCertIfGiven
			cfg.ClientCAs = pool
		}
	}
	return cfg, nil
}

// CertFingerprint returns the certificate SHA-256 fingerprint (colon-separated uppercase hex), for admins to verify/pin on devices.
func CertFingerprint(cert tls.Certificate) string {
	if len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	hexed := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, len(hexed)/2)
	for i := 0; i < len(hexed); i += 2 {
		parts = append(parts, hexed[i:i+2])
	}
	return strings.Join(parts, ":")
}

// peerIdentity takes the client certificate identity: first DNS SAN, then CN; no certificate returns "".
func peerIdentity(c net.Conn) string {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return ""
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	if len(certs[0].DNSNames) > 0 {
		return certs[0].DNSNames[0]
	}
	return certs[0].Subject.CommonName
}

// ServeTLS receives Syslog on a TLS listener (RFC 5425, length-prefix framing, newline framing also accepted), returning when ctx ends.
// A failed handshake (including a non-compliant mTLS certificate) only drops that connection and counts it in the log; other receive methods are unaffected.
func ServeTLS(ctx context.Context, ln net.Listener, p *Pipeline) error {
	go func() { <-ctx.Done(); _ = ln.Close() }() // closing unblocks Accept at shutdown
	Stats.TLSUp.Store(true)
	defer Stats.TLSUp.Store(false)
	var conns sync.WaitGroup
	defer conns.Wait()
	lim := newConnLimiter(maxStreamConns, maxStreamConnsPerIP)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return nil
		}
		release, ok := lim.admit(c)
		if !ok {
			continue
		}
		conns.Add(1)
		go func(c net.Conn) {
			defer conns.Done()
			defer release()
			defer func() { _ = c.Close() }()                         // the reader is done with the connection
			stop := context.AfterFunc(ctx, func() { _ = c.Close() }) // unblocks the read at shutdown
			defer stop()
			if tc, ok := c.(*tls.Conn); ok {
				if err := c.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
					return
				}
				if err := tc.HandshakeContext(ctx); err != nil {
					log.Printf("Syslog TLS handshake failed (%s): %v", hostOf(c.RemoteAddr()), err)
					return
				}
				if err := c.SetDeadline(time.Time{}); err != nil {
					return
				}
			}
			src := peerIdentity(c)
			if src == "" {
				src = hostOf(c.RemoteAddr())
			}
			f := NewFrameReader(c)
			for {
				_ = c.SetReadDeadline(time.Now().Add(streamIdleTimeout)) // idle TLS connections are dropped
				b, err := f.Next()
				if err != nil {
					return
				}
				if len(b) > 0 {
					p.Line(b, src, "tls", time.Now(), true)
				}
			}
		}(c)
	}
}
