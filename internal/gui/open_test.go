package gui

import (
	"fmt"
	"strings"
	"testing"
)

func TestMacOpenWaitsAndTriesTheNextBrowser(t *testing.T) {
	var ran []string
	ok := openAppWindowWith("http://127.0.0.1:8787/", "darwin",
		func(name string, args ...string) error {
			t.Fatalf("darwin launch should wait, started %s %v", name, args)
			return nil
		},
		func(name string, args ...string) error {
			line := strings.Join(append([]string{name}, args...), " ")
			ran = append(ran, line)
			if strings.Contains(line, "Google Chrome") {
				return fmt.Errorf("unable to find application")
			}
			return nil
		},
	)
	if !ok {
		t.Fatal("expected a later browser to open")
	}
	if len(ran) != 2 || !strings.Contains(ran[0], "Google Chrome") || !strings.Contains(ran[1], "Microsoft Edge") {
		t.Fatalf("%v", ran)
	}
}

func TestMacOpenFailsClosedWhenEveryLauncherFails(t *testing.T) {
	ok := openAppWindowWith("http://127.0.0.1:8787/", "darwin",
		func(string, ...string) error { return nil },
		func(string, ...string) error { return fmt.Errorf("missing") },
	)
	if ok {
		t.Fatal("expected fallback when every macOS launcher fails")
	}
}
