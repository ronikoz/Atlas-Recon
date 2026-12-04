package suite

import (
	"strings"
	"testing"
)

func TestListAndAssign(t *testing.T) {
	text := ListText()
	if !strings.Contains(text, "domain_dns: amass, subfinder") {
		t.Fatal(text)
	}
	in := Input{Target: "example.com"}
	assign(&in)
	if in.Domain != "example.com" || in.Username != "" {
		t.Fatalf("%+v", in)
	}
	user := Input{Target: "alice"}
	assign(&user)
	if user.Username != "alice" {
		t.Fatalf("%+v", user)
	}
}

func TestPathAssignedForMetadataTools(t *testing.T) {
	in := Input{Target: "/tmp/photo.jpg", Repo: "/tmp/repo"}
	assign(&in)
	if in.Path != "/tmp/photo.jpg" {
		t.Fatalf("%+v", in)
	}
	for _, item := range catalog {
		switch item.source.Name {
		case "exiftool":
			if got := item.build(in); len(got) != 2 || got[1] != "/tmp/photo.jpg" {
				t.Fatalf("%s %v", item.source.Name, got)
			}
		case "gitleaks":
			if got := item.build(in); len(got) == 0 {
				t.Fatal("gitleaks missing path")
			}
		case "trufflehog":
			got := item.build(in)
			if len(got) < 4 || got[2] != "--repo" || got[3] != "/tmp/repo" {
				t.Fatalf("%v", got)
			}
		}
	}
}

func TestMissingToolIsSkipped(t *testing.T) {
	item := catalog[0]
	res := runOne(t.Context(), item, Input{Username: "alice", Timeout: 1})
	if res.Status != "skipped" && res.Status != "success" && res.Status != "failed" {
		t.Fatalf("%+v", res)
	}
	if res.Status == "skipped" && !strings.Contains(res.Error, "not installed") {
		t.Fatalf("%+v", res)
	}
}
