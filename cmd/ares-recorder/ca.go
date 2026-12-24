package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// caAuthority is a local capture CA used to mint short-lived leaf certificates
// for in-scope HTTPS interception. Its private key stays in the recorder data
// directory (mode 0600); install only ca.crt into the browser/OS trust store.
type caAuthority struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	keyPEM  []byte

	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func loadOrCreateCA(dir string) (*caAuthority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create recorder data dir: %w", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	if certPEM, cerr := os.ReadFile(certPath); cerr == nil {
		keyPEM, kerr := os.ReadFile(keyPath)
		if kerr != nil {
			return nil, fmt.Errorf("CA certificate exists but key is unreadable: %w", kerr)
		}
		return parseCA(certPEM, keyPEM)
	}
	certPEM, keyPEM, err := generateCA()
	if err != nil {
		return nil, err
	}
	// Write key first with restrictive permissions.
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write CA key: %w", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return nil, fmt.Errorf("chmod CA key: %w", err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}
	return parseCA(certPEM, keyPEM)
}

func parseCA(certPEM, keyPEM []byte) (*caAuthority, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("CA certificate is not a CA")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("invalid CA key PEM")
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(kb.Bytes); err == nil {
		ec, ok := k.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("CA key must be ECDSA")
		}
		key = ec
	} else {
		return nil, fmt.Errorf("parse CA key: %w", err)
	}
	return &caAuthority{cert: cert, key: key, certPEM: certPEM, keyPEM: keyPEM, cache: map[string]*tls.Certificate{}}, nil
}

func generateCA() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ARES X Capture CA", Organization: []string{"ARES X"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

// leafForHost returns a cached short-lived certificate valid for host (DNS
// name or IP literal).
func (c *caAuthority) leafForHost(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, errors.New("empty certificate host")
	}
	c.mu.Lock()
	if cert, ok := c.cache[host]; ok && time.Now().Before(cert.Leaf.NotAfter.Add(-time.Hour)) {
		c.mu.Unlock()
		return cert, nil
	}
	c.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	notAfter := now.Add(24 * time.Hour)
	if c.cert.NotAfter.Before(notAfter) {
		notAfter = c.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"ARES X Capture"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tlsCert.Leaf = parsed
	c.mu.Lock()
	c.cache[host] = tlsCert
	c.mu.Unlock()
	return tlsCert, nil
}

func installInstructions(caPath string) string {
	return fmt.Sprintf(`ARES X Recorder CA installation (authorized testing only)

1. Start the recorder, then fetch the public CA certificate:
   curl -o ares-capture-ca.crt http://127.0.0.1:8791/ca.crt
   (the certificate is also stored at %s)

2. Configure the browser or HTTP client to use the recording proxy:
   Proxy (HTTP and HTTPS): 127.0.0.1:8791

3. Trust the CA ONLY in a dedicated testing browser profile / OS user:
   - Firefox: Settings > Privacy & Security > Certificates > View Certificates >
     Authorities > Import > select ares-capture-ca.crt > "Trust this CA to identify websites".
   - Chrome/Chromium (Linux): certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "ARES X Capture CA" -i ares-capture-ca.crt
   - macOS keychain: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ares-capture-ca.crt
   - curl: curl --proxy http://127.0.0.1:8791 --cacert ares-capture-ca.crt https://example.org/
   - Remove the CA and close the dedicated profile when the engagement ends.

Scope: only hostnames matching ARES_RECORDER_SCOPE are intercepted; all other
CONNECT/HTTP requests are rejected with 403. Authorization, Cookie and API-key
headers are redacted before receipts are sent to ARES /api/traffic.
`, caPath)
}
