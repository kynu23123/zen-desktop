package headlessproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/certstore"
)

func generateCA(now time.Time) (certstore.CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("generate session key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return certstore.CA{}, fmt.Errorf("generate session certificate serial: %w", err)
	}
	serial.Add(serial, big.NewInt(1))
	root := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Zen Fork HTTPS Session CA"},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(8 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("create session root certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("parse session root certificate: %w", err)
	}
	return certstore.CA{Cert: parsed, Key: key}, nil
}

func writePublicCA(path string, cert []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create new public certificate file: %w", err)
	}
	err = errors.Join(pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: cert}), f.Close())
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write public certificate: %w", err)
	}
	return nil
}
