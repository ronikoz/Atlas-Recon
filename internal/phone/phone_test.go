package phone

import (
	"testing"

	"github.com/nyaruka/phonenumbers"
)

func TestAnalyzeUS(t *testing.T) {
	got := Analyze("+1 415 555 2671")
	if !got.Valid || got.E164 != "+14155552671" || got.RegionCode != "US" {
		t.Fatalf("%+v", got)
	}
	if got.SocialLinks["WhatsApp"] != "https://wa.me/14155552671" {
		t.Fatalf("whatsapp %s", got.SocialLinks["WhatsApp"])
	}
	if got.Dorks["Facebook"] == "" {
		t.Fatal("missing dork")
	}
	if got.LineType == "" {
		t.Fatal("missing line type")
	}
}

func TestAnalyzeRejectsShort(t *testing.T) {
	got := Analyze("123")
	if got.Valid || got.Error == "" {
		t.Fatalf("%+v", got)
	}
}

func TestAnalyzeIsrael(t *testing.T) {
	got := Analyze("+972501234567")
	if !got.Valid || got.RegionCode != "IL" || got.CallingCode != "972" {
		t.Fatalf("%+v", got)
	}
	if got.LineType == "" || got.Carrier == "" {
		t.Fatalf("expected line type and carrier, got %+v", got)
	}
}

func TestExampleMobileHasTypeAndCarrier(t *testing.T) {
	example := phonenumbers.GetExampleNumberForType("IL", phonenumbers.MOBILE)
	if example == nil {
		t.Fatal("missing example")
	}
	got := Analyze(phonenumbers.Format(example, phonenumbers.E164))
	if got.LineType != "MOBILE" || got.Carrier == "" || got.RegionCode != "IL" {
		t.Fatalf("%+v", got)
	}
}
