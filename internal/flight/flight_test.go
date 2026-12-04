package flight

import "testing"

func TestDecodeState(t *testing.T) {
	row := []any{"abc123", "TEST1  ", "US", nil, nil, 2.35, 48.85, 1000.0, false, 200.0}
	craft, ok := decodeState(row)
	if !ok || craft.Callsign != "TEST1" || craft.Latitude != 48.85 || craft.Longitude != 2.35 {
		t.Fatalf("%+v %v", craft, ok)
	}
	if _, ok := decodeState([]any{"short"}); ok {
		t.Fatal("expected short row to fail")
	}
}
