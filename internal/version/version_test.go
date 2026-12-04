package version

import "testing"

func TestStringAndUserAgent(t *testing.T) {
	oldVersion, oldCommit, oldDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = oldVersion, oldCommit, oldDate
	})
	Version, Commit, Date = "0.8.0", "abc", "2026-12-04"
	if got := String(); got != "Atlas-Recon 0.8.0 (abc) built 2026-12-04" {
		t.Fatal(got)
	}
	if got := UserAgent(); got != "Atlas-Recon/0.8.0" {
		t.Fatal(got)
	}
	Version = ""
	if got := UserAgent(); got != "Atlas-Recon/dev" {
		t.Fatal(got)
	}
}
