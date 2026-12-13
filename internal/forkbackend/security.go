package forkbackend

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/certstore"
)

type CertificateStatus struct {
	Status  string     `json:"status"`
	Expires *time.Time `json:"expires,omitempty"`
	SHA256  string     `json:"sha256,omitempty"`
	Trust   string     `json:"trust"`
}

func CheckCertificate(path string, now time.Time) CertificateStatus {
	status := CertificateStatus{Status: "no_certificate_supplied", Trust: "not_checked_against_os_store"}
	if path == "" {
		return status
	}
	status.Status = "unreadable_or_invalid_ca"
	file, err := os.Open(path)
	if err != nil {
		return status
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil || len(b) > 64*1024 {
		return status
	}
	if block, _ := pem.Decode(b); block != nil {
		if block.Type != "CERTIFICATE" {
			return status
		}
		b = block.Bytes
	}
	cert, err := x509.ParseCertificate(b)
	if err != nil || !cert.IsCA || cert.CheckSignatureFrom(cert) != nil {
		return status
	}
	digest := sha256.Sum256(cert.Raw)
	status.SHA256 = hex.EncodeToString(digest[:])
	status.Expires = &cert.NotAfter
	switch {
	case now.Before(cert.NotBefore):
		status.Status = "not_yet_valid"
	case !now.Before(cert.NotAfter):
		status.Status = "expired"
	default:
		status.Status = "validity_period_and_self_signature_ok"
		if err := certstore.VerifyPublicRoot(cert, now); err == nil {
			status.Trust = "verified_against_os_store"
		} else {
			status.Trust = "os_trust_not_verified"
		}
	}
	return status
}
