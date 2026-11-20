package certs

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

	"github.com/rs/zerolog/log"
)

var ErrInvalidPEM = errors.New("invalid pem file")

type fileCertificate struct {
	certPath string
	keyPath  string
	mu       sync.Mutex
	modified time.Time
	cert     *tls.Certificate
}

func (f *fileCertificate) get() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	modified := latestModification(f.certPath, f.keyPath)
	if f.cert != nil && modified.Equal(f.modified) {
		return f.cert, nil
	}

	cert, err := tls.LoadX509KeyPair(f.certPath, f.keyPath)
	if err != nil && f.cert != nil {
		log.Warn().Err(err).Str("cert", f.certPath).Msg("reload tls certificate; keeping the previous one")
		f.modified = modified
		return f.cert, nil
	}

	if err != nil {
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}

	f.cert, f.modified = &cert, modified
	return f.cert, nil
}

func latestModification(paths ...string) time.Time {
	var latest time.Time
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
	}

	return latest
}

func EnsureSelfSigned(certPath, keyPath string) error {
	if regularFile(certPath) && regularFile(keyPath) {
		return nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return fmt.Errorf("serial: %w", err)
	}

	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}

	if host, err := os.Hostname(); err == nil && host != "" {
		template.Subject.CommonName = host
		template.DNSNames = append(template.DNSNames, host)
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("create certificate: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal key: %w", err)
	}

	if err := WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})); err != nil {
		return err
	}

	return WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func WriteFile(path string, data []byte) error {
	mode, err := pemMode(data)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}

	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}

	defer func() { _ = os.Remove(temp.Name()) }()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}

	if err := temp.Chmod(mode); err != nil {
		_ = temp.Close()
		return err
	}

	if err := temp.Close(); err != nil {
		return err
	}

	return os.Rename(temp.Name(), path)
}

func pemMode(data []byte) (os.FileMode, error) {
	certificates := false
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if strings.HasSuffix(block.Type, "PRIVATE KEY") {
			return 0o600, nil
		}

		if _, err := x509.ParseCertificate(block.Bytes); block.Type == "CERTIFICATE" && err == nil {
			certificates = true
		}
	}

	if !certificates {
		return 0, fmt.Errorf("%w: expected PEM certificates or a PEM private key", ErrInvalidPEM)
	}

	return 0o644, nil
}

func inspect(name, source, path string) Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		return Certificate{Name: name, Source: source}
	}

	return inspectPEM(name, source, data)
}

func inspectPEM(name, source string, data []byte) Certificate {
	cert := Certificate{Name: name, Source: source}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}

		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return cert
		}

		cert.Issuer, cert.NotAfter, cert.Ready = leaf.Issuer.String(), leaf.NotAfter, time.Now().Before(leaf.NotAfter)
		return cert
	}

	return cert
}
