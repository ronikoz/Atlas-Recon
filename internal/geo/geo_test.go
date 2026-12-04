package geo

import "testing"

func TestAssessAndCoords(t *testing.T) {
	broad := Assess([]string{"10", "20", "10", "20"}, "boundary", "country", 0.2)
	if broad.Confidence != "very_low" {
		t.Fatalf("confidence %s", broad.Confidence)
	}
	if len(broad.Issues) < 2 {
		t.Fatalf("issues %+v", broad.Issues)
	}
	tight := Assess([]string{"1", "1.001", "2", "2.001"}, "place", "house", 0.9)
	if tight.Confidence != "very_high" {
		t.Fatalf("tight %s", tight.Confidence)
	}
	lat, lon, ok := parseCoords("48.8566, 2.3522")
	if !ok || lat < 48 || lon < 2 {
		t.Fatalf("coords %v %v %v", lat, lon, ok)
	}
	if _, _, ok := parseCoords("Paris, France"); ok {
		t.Fatal("city name parsed as coordinates")
	}
	km := Haversine(48.8566, 2.3522, 48.8566, 2.3522)
	if km > 0.01 {
		t.Fatalf("distance %f", km)
	}
	minLat, _, maxLat, _ := BBox(0, 0, 111)
	if maxLat-minLat < 1.9 || maxLat-minLat > 2.1 {
		t.Fatalf("bbox span %f", maxLat-minLat)
	}
}
