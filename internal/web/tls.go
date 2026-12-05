package web

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
)

// CertInfo is one certificate in a TLS chain.
type CertInfo struct {
	Subject           string    `json:"subject"`
	SubjectAltNames   []string  `json:"subject_alt_names,omitempty"`
	Issuer            string    `json:"issuer"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	ExpiresInDays     int       `json:"expires_in_days"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	KeyAlgorithm      string    `json:"key_algorithm"`
	KeyBits           int       `json:"key_bits,omitempty"`
	SelfSigned        bool      `json:"self_signed"`
	IsCA              bool      `json:"is_ca"`
}

// CertChain is the leaf → intermediates → root view of PeerCertificates.
type CertChain struct {
	Leaf          CertInfo   `json:"leaf"`
	Intermediates []CertInfo `json:"intermediates,omitempty"`
	Root          *CertInfo  `json:"root,omitempty"`
	Valid         bool       `json:"valid"`
	ExpiresInDays int        `json:"expires_in_days"`
	Issues        []string   `json:"issues,omitempty"`
}

// ExtractChain walks tls.ConnectionState peer certificates.
func ExtractChain(tlsState *tls.ConnectionState) CertChain {
	if tlsState == nil || len(tlsState.PeerCertificates) == 0 {
		return CertChain{Valid: false, Issues: []string{"no certificates"}}
	}
	certs := tlsState.PeerCertificates
	var chain CertChain
	chain.Leaf = ExtractCert(certs[0])
	chain.ExpiresInDays = chain.Leaf.ExpiresInDays
	chain.Valid = true

	for i := 1; i < len(certs); i++ {
		info := ExtractCert(certs[i])
		if info.IsCA && info.SelfSigned && i == len(certs)-1 {
			root := info
			chain.Root = &root
			continue
		}
		chain.Intermediates = append(chain.Intermediates, info)
	}
	// If last cert looks like a root but wasn't tagged above.
	if chain.Root == nil && len(certs) > 1 {
		last := ExtractCert(certs[len(certs)-1])
		if last.IsCA && last.SelfSigned {
			chain.Root = &last
			if len(chain.Intermediates) > 0 {
				chain.Intermediates = chain.Intermediates[:len(chain.Intermediates)-1]
			}
		}
	}

	now := time.Now()
	check := func(c CertInfo, label string) {
		if now.After(c.NotAfter) {
			chain.Valid = false
			chain.Issues = append(chain.Issues, label+" expired")
		} else if c.ExpiresInDays <= 30 {
			chain.Issues = append(chain.Issues, label+" expiring soon")
		}
		if c.KeyAlgorithm == "RSA" && c.KeyBits > 0 && c.KeyBits < 2048 {
			chain.Issues = append(chain.Issues, label+" weak RSA key")
		}
		if c.KeyAlgorithm == "ECDSA" && c.KeyBits > 0 && c.KeyBits < 256 {
			chain.Issues = append(chain.Issues, label+" weak ECDSA key")
		}
	}
	check(chain.Leaf, "leaf")
	for i, c := range chain.Intermediates {
		check(c, fmt.Sprintf("intermediate[%d]", i))
	}
	if chain.Root != nil {
		check(*chain.Root, "root")
	}
	return chain
}

// ExtractCert maps an x509 certificate into CertInfo.
func ExtractCert(cert *x509.Certificate) CertInfo {
	if cert == nil {
		return CertInfo{}
	}
	fp := sha256.Sum256(cert.Raw)
	info := CertInfo{
		Subject:           cert.Subject.CommonName,
		SubjectAltNames:   append([]string{}, cert.DNSNames...),
		Issuer:            cert.Issuer.CommonName,
		NotBefore:         cert.NotBefore,
		NotAfter:          cert.NotAfter,
		ExpiresInDays:     int(time.Until(cert.NotAfter).Hours() / 24),
		FingerprintSHA256: fmt.Sprintf("%x", fp),
		SelfSigned:        cert.Issuer.CommonName == cert.Subject.CommonName || cert.CheckSignatureFrom(cert) == nil,
		IsCA:              cert.IsCA,
	}
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.KeyAlgorithm = "RSA"
		info.KeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		info.KeyAlgorithm = "ECDSA"
		info.KeyBits = pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		info.KeyAlgorithm = "Ed25519"
		info.KeyBits = 256
	default:
		info.KeyAlgorithm = strings.TrimPrefix(fmt.Sprintf("%T", cert.PublicKey), "*")
	}
	return info
}
