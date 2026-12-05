package mailsec

import (
	"context"
	"errors"
	"testing"
)

func TestCheckSPFPresent(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(string) ([]string, error) {
		return []string{"v=spf1 include:_spf.google.com ~all"}, nil
	}
	res := CheckSPF(context.Background(), "example.com")
	if !res.Present || res.Policy != "softfail" || res.AllQual != "~all" {
		t.Fatalf("%+v", res)
	}
}

func TestCheckSPFPermissive(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(string) ([]string, error) {
		return []string{"v=spf1 +all"}, nil
	}
	res := CheckSPF(context.Background(), "example.com")
	if len(res.Issues) == 0 {
		t.Fatal("expected permissive issue")
	}
}

func TestCheckSPFMissing(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(string) ([]string, error) { return []string{"something else"}, nil }
	res := CheckSPF(context.Background(), "example.com")
	if res.Present {
		t.Fatal("expected missing")
	}
}

func TestCheckDMARCReject(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(name string) ([]string, error) {
		if name == "_dmarc.example.com" {
			return []string{"v=DMARC1; p=reject; pct=100"}, nil
		}
		return nil, errors.New("nx")
	}
	res := CheckDMARC(context.Background(), "example.com")
	if !res.Present || res.Policy != "reject" || len(res.Issues) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestCheckDMARCNone(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(string) ([]string, error) {
		return []string{"v=DMARC1; p=none"}, nil
	}
	res := CheckDMARC(context.Background(), "example.com")
	if len(res.Issues) == 0 {
		t.Fatal("expected warning")
	}
}

func TestCheckDKIMFound(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(name string) ([]string, error) {
		if name == "default._domainkey.example.com" {
			return []string{"v=DKIM1; k=rsa; p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKx"}, nil
		}
		return nil, errors.New("nx")
	}
	res := CheckDKIM(context.Background(), "example.com", []string{"default"})
	if len(res) != 1 || !res[0].Present {
		t.Fatalf("%+v", res)
	}
}

func TestCheckDKIMNotFound(t *testing.T) {
	orig := lookupTXT
	defer func() { lookupTXT = orig }()
	lookupTXT = func(string) ([]string, error) { return nil, errors.New("nxdomain") }
	res := CheckDKIM(context.Background(), "example.com", []string{"default"})
	if len(res) != 1 || res[0].Present {
		t.Fatalf("%+v", res)
	}
}
