package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func testCert(t *testing.T, template *x509.Certificate, parent *x509.Certificate, parentKey any, key any) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = template
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicOf(key), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func publicOf(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	default:
		return nil
	}
}

func TestExtractChainLeafOnly(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "leaf.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{"leaf.example"},
	}
	cert := testCert(t, tmpl, nil, nil, key)
	chain := ExtractChain(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	if chain.Leaf.Subject != "leaf.example" {
		t.Fatalf("%+v", chain.Leaf)
	}
	if len(chain.Intermediates) != 0 || chain.Root != nil {
		t.Fatalf("%+v", chain)
	}
}

func TestExtractChainFull(t *testing.T) {
	rootKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	intKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rootT := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	root := testCert(t, rootT, nil, nil, rootKey)
	intT := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Intermediate CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(180 * 24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	inter := testCert(t, intT, root, rootKey, intKey)
	leafT := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "www.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(60 * 24 * time.Hour),
		DNSNames: []string{"www.example"},
	}
	leaf := testCert(t, leafT, inter, intKey, leafKey)
	chain := ExtractChain(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, inter, root}})
	if chain.Leaf.Subject != "www.example" {
		t.Fatalf("leaf=%+v", chain.Leaf)
	}
	if len(chain.Intermediates) != 1 || chain.Intermediates[0].Subject != "Intermediate CA" {
		t.Fatalf("intermediates=%+v", chain.Intermediates)
	}
	if chain.Root == nil || chain.Root.Subject != "Root CA" {
		t.Fatalf("root=%+v", chain.Root)
	}
}

func TestExtractChainExpiring(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "soon"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour),
	}
	cert := testCert(t, tmpl, nil, nil, key)
	chain := ExtractChain(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	found := false
	for _, issue := range chain.Issues {
		if issue == "leaf expiring soon" {
			found = true
		}
	}
	if !found {
		t.Fatalf("issues=%v", chain.Issues)
	}
}

func TestExtractCertRSA2048(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	cert := testCert(t, tmpl, nil, nil, key)
	info := ExtractCert(cert)
	if info.KeyAlgorithm != "RSA" || info.KeyBits != 2048 {
		t.Fatalf("%+v", info)
	}
}

func TestExtractCertECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ecdsa"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
	}
	cert := testCert(t, tmpl, nil, nil, key)
	info := ExtractCert(cert)
	if info.KeyAlgorithm != "ECDSA" || info.KeyBits != 256 {
		t.Fatalf("%+v", info)
	}
}
