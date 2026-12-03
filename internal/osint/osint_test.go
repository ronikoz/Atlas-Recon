package osint

import "testing"

func TestCluster(t *testing.T) {
	got := cluster(map[string][]string{
		"b.example.com": {"1.1.1.1"},
		"a.example.com": {"1.1.1.1", "2001:db8::1"},
	})
	if len(got["1.1.1.1"]) != 2 || got["1.1.1.1"][0] != "a.example.com" {
		t.Fatalf("%+v", got)
	}
}
