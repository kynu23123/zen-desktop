package forkbackend

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCertificateStatusUsesPublicCertificateOnly(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	end := now.Add(time.Hour).Truncate(time.Second)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: end}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ca.der")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CheckCertificate(path, now); got.Status != "validity_period_and_self_signature_ok" || got.Expires == nil || !got.Expires.Equal(end) || got.SHA256 == "" {
		t.Fatalf("status = %+v, want valid public CA with expiration", got)
	}
	if got := CheckCertificate(path, end).Status; got != "expired" {
		t.Fatalf("status = %s, want expired", got)
	}
}
