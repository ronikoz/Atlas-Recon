// Package geo geocodes places with Nominatim and scores how precise the hit is.
package geo

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Accuracy describes how tight a geocoder hit is.
type Accuracy struct {
	Confidence  string   `json:"confidence"`
	PrecisionKm float64  `json:"precision_km"`
	Issues      []string `json:"issues"`
}

// Place is a resolved location.
type Place struct {
	Found    bool              `json:"found"`
	Query    string            `json:"query"`
	Address  string            `json:"address,omitempty"`
	Lat      float64           `json:"lat,omitempty"`
	Lon      float64           `json:"lon,omitempty"`
	Accuracy Accuracy          `json:"accuracy"`
	Links    map[string]string `json:"links,omitempty"`
	NASA     string            `json:"nasa,omitempty"`
	Error    string            `json:"error,omitempty"`
}

type nominatimHit struct {
	DisplayName string            `json:"display_name"`
	Lat         string            `json:"lat"`
	Lon         string            `json:"lon"`
	Class       string            `json:"class"`
	Type        string            `json:"type"`
	Importance  float64           `json:"importance"`
	BoundingBox []string          `json:"boundingbox"`
	Address     map[string]string `json:"address"`
}

// Search geocodes query. A "lat,lon" query is treated as exact coordinates.
func Search(ctx context.Context, query, nasaKey string) (Place, error) {
	return SearchWith(ctx, query, nasaKey, nil)
}

// SearchWith uses client for Nominatim. A nil client uses the shared client.
func SearchWith(ctx context.Context, query, nasaKey string, client *http.Client) (Place, error) {
	query = strings.TrimSpace(query)
	place := Place{Query: query, Accuracy: Accuracy{Issues: []string{}}}
	if query == "" {
		place.Error = "empty query"
		return place, fmt.Errorf("empty query")
	}
	if lat, lon, ok := parseCoords(query); ok {
		place.Found = true
		place.Address = "Coordinates input"
		place.Lat = lat
		place.Lon = lon
		place.Accuracy = Accuracy{Confidence: "exact", PrecisionKm: 0, Issues: []string{}}
		place.Links = Links(lat, lon)
		place.NASA = NASA(lat, lon, nasaKey)
		return place, nil
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	endpoint := "https://nominatim.openstreetmap.org/search?format=jsonv2&limit=1&q=" + url.QueryEscape(query)
	var hits []nominatimHit
	if err := httpclient.GetJSON(ctx, client, endpoint, &hits); err != nil {
		place.Error = err.Error()
		return place, err
	}
	if len(hits) == 0 {
		place.Error = "location not found"
		return place, fmt.Errorf("location not found")
	}
	hit := hits[0]
	lat, err1 := strconv.ParseFloat(hit.Lat, 64)
	lon, err2 := strconv.ParseFloat(hit.Lon, 64)
	if err1 != nil || err2 != nil {
		place.Error = "invalid coordinates from geocoder"
		return place, fmt.Errorf("%s", place.Error)
	}
	place.Found = true
	place.Address = hit.DisplayName
	place.Lat = lat
	place.Lon = lon
	place.Accuracy = Assess(hit.BoundingBox, hit.Class, hit.Type, hit.Importance)
	place.Links = Links(lat, lon)
	place.NASA = NASA(lat, lon, nasaKey)
	return place, nil
}

func parseCoords(query string) (float64, float64, bool) {
	parts := strings.Split(query, ",")
	if len(parts) != 2 {
		return 0, 0, false
	}
	lat, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	lon, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	if lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return 0, 0, false
	}
	return lat, lon, true
}

// Assess scores a Nominatim bounding box. maxRange is in degrees.
func Assess(bbox []string, className, kind string, importance float64) Accuracy {
	acc := Accuracy{Confidence: "low", Issues: []string{}}
	if len(bbox) >= 4 {
		latMin, e1 := strconv.ParseFloat(bbox[0], 64)
		latMax, e2 := strconv.ParseFloat(bbox[1], 64)
		lonMin, e3 := strconv.ParseFloat(bbox[2], 64)
		lonMax, e4 := strconv.ParseFloat(bbox[3], 64)
		if e1 == nil && e2 == nil && e3 == nil && e4 == nil {
			maxRange := math.Max(latMax-latMin, lonMax-lonMin)
			acc.PrecisionKm = maxRange * 111
			switch {
			case maxRange > 0.5:
				acc.Confidence = "very_low"
				acc.Issues = append(acc.Issues, "Country/region-level result only")
			case maxRange > 0.1:
				acc.Confidence = "low"
				acc.Issues = append(acc.Issues, "City/province-level precision")
			case maxRange > 0.01:
				acc.Confidence = "medium"
				acc.Issues = append(acc.Issues, "Neighborhood-level precision")
			default:
				acc.Confidence = "high"
				if importance > 0.7 {
					acc.Confidence = "very_high"
				}
			}
		}
	}
	if className == "boundary" {
		acc.Issues = append(acc.Issues, "Result is an administrative boundary")
	}
	switch kind {
	case "country", "state", "county":
		acc.Issues = append(acc.Issues, fmt.Sprintf("Result is %s-level, try with a city name for precision", kind))
	}
	return acc
}

// Haversine returns the distance in kilometers between two points.
func Haversine(lat1, lon1, lat2, lon2 float64) float64 {
	const earth = 6371.0
	r := func(d float64) float64 { return d * math.Pi / 180 }
	dLat := r(lat2 - lat1)
	dLon := r(lon2 - lon1)
	a := math.Sin(dLat/2)*math.Sin(dLat/2) + math.Cos(r(lat1))*math.Cos(r(lat2))*math.Sin(dLon/2)*math.Sin(dLon/2)
	return 2 * earth * math.Asin(math.Sqrt(a))
}

// Links are map URLs for a coordinate.
func Links(lat, lon float64) map[string]string {
	return map[string]string{
		"Google Maps":      fmt.Sprintf("https://www.google.com/maps?q=%f,%f", lat, lon),
		"OpenStreetMap":    fmt.Sprintf("https://www.openstreetmap.org/#map=15/%f/%f", lat, lon),
		"Google Earth Web": fmt.Sprintf("https://earth.google.com/web/@%f,%f,1000a,35y,0h,0t,0r", lat, lon),
	}
}

// NASA builds an Earth imagery URL. It does not call NASA.
func NASA(lat, lon float64, apiKey string) string {
	if apiKey == "" {
		apiKey = "DEMO_KEY"
	}
	return fmt.Sprintf("https://api.nasa.gov/planetary/earth/imagery?lon=%f&lat=%f&dim=0.1&api_key=%s", lon, lat, url.QueryEscape(apiKey))
}

// BBox returns a degree box around lat,lon for radiusKm. 1 degree latitude is about 111km.
func BBox(lat, lon float64, radiusKm int) (minLat, minLon, maxLat, maxLon float64) {
	if radiusKm <= 0 {
		radiusKm = 50
	}
	delta := float64(radiusKm) / 111.0
	return lat - delta, lon - delta, lat + delta, lon + delta
}

// Format renders a place for the terminal.
func Format(place Place) string {
	if !place.Found {
		if place.Error != "" {
			return "Not found: " + place.Error + "\n"
		}
		return "Not found.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Location: %s\n", place.Address)
	fmt.Fprintf(&b, "Coordinates: %.6f, %.6f\n", place.Lat, place.Lon)
	fmt.Fprintf(&b, "Confidence: %s", place.Accuracy.Confidence)
	if place.Accuracy.PrecisionKm > 0 {
		fmt.Fprintf(&b, " (about %.0f km)", place.Accuracy.PrecisionKm)
	}
	b.WriteString("\n")
	for _, issue := range place.Accuracy.Issues {
		fmt.Fprintf(&b, "  - %s\n", issue)
	}
	for name, link := range place.Links {
		fmt.Fprintf(&b, "%s: %s\n", name, link)
	}
	if place.NASA != "" {
		fmt.Fprintf(&b, "NASA imagery: %s\n", place.NASA)
	}
	return b.String()
}
