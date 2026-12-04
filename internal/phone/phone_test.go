package phone

import "testing"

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
}
