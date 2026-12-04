package htmlutil

import "testing"

func TestTitleAndRefs(t *testing.T) {
	src := `<html><head><title> Home </title><link href="/style.css"></head><body><a href="../b#x">B</a><img src="/a.png"><a href="mailto:a@example.com">M</a></body></html>`
	if got := Title(src); got != "Home" {
		t.Fatalf("title %q", got)
	}
	refs := Refs(src)
	if len(refs) != 4 {
		t.Fatalf("refs %+v", refs)
	}
	if refs[0] != "/style.css" || refs[1] != "../b#x" || refs[2] != "/a.png" {
		t.Fatalf("unexpected refs %+v", refs)
	}
}
