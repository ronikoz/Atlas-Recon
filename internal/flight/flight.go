// Package flight lists aircraft from the OpenSky Network inside a box around a place.
package flight

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/geo"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Aircraft is one airborne state vector.
type Aircraft struct {
	ICAO      string  `json:"icao"`
	Callsign  string  `json:"callsign"`
	Country   string  `json:"country"`
	Latitude  float64 `json:"latitude"`
	Longitude float64 `json:"longitude"`
	Velocity  float64 `json:"velocity_mps"`
}

// Result is a flight query.
type Result struct {
	Query   string     `json:"query"`
	Address string     `json:"address,omitempty"`
	Lat     float64    `json:"lat,omitempty"`
	Lon     float64    `json:"lon,omitempty"`
	Radius  int        `json:"radius_km"`
	Warning string     `json:"warning,omitempty"`
	Flights []Aircraft `json:"flights"`
	Error   string     `json:"error,omitempty"`
}

type statesResponse struct {
	States [][]any `json:"states"`
}

// Search resolves target to a point and reads OpenSky states in that box.
func Search(ctx context.Context, target string, radiusKm int) (Result, error) {
	return SearchWith(ctx, target, radiusKm, nil)
}

// SearchWith uses client for OpenSky. Geocoding uses the default Nominatim client
// unless target is already "lat,lon".
func SearchWith(ctx context.Context, target string, radiusKm int, client *http.Client) (Result, error) {
	if radiusKm <= 0 {
		radiusKm = 100
	}
	out := Result{Query: target, Radius: radiusKm, Flights: []Aircraft{}}
	place, err := geo.Search(ctx, target, "")
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	out.Address = place.Address
	out.Lat = place.Lat
	out.Lon = place.Lon
	if place.Accuracy.Confidence == "very_low" || place.Accuracy.Confidence == "low" {
		out.Warning = fmt.Sprintf("Low precision (about %.0f km). Results may be inaccurate.", place.Accuracy.PrecisionKm)
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	minLat, minLon, maxLat, maxLon := geo.BBox(place.Lat, place.Lon, radiusKm)
	endpoint := fmt.Sprintf("%s?lamin=%f&lomin=%f&lamax=%f&lomax=%f", endpointBase, minLat, minLon, maxLat, maxLon)
	var payload statesResponse
	if err := httpclient.GetJSON(ctx, client, endpoint, &payload); err != nil {
		out.Error = err.Error()
		return out, err
	}
	for _, row := range payload.States {
		craft, ok := decodeState(row)
		if ok {
			out.Flights = append(out.Flights, craft)
		}
	}
	return out, nil
}

func decodeState(row []any) (Aircraft, bool) {
	if len(row) < 10 {
		return Aircraft{}, false
	}
	lat, ok1 := asFloat(row[6])
	lon, ok2 := asFloat(row[5])
	if !ok1 || !ok2 {
		return Aircraft{}, false
	}
	velocity, _ := asFloat(row[9])
	return Aircraft{
		ICAO:      asString(row[0]),
		Callsign:  strings.TrimSpace(asString(row[1])),
		Country:   asString(row[2]),
		Latitude:  lat,
		Longitude: lon,
		Velocity:  velocity,
	}, true
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

var endpointBase = "https://opensky-network.org/api/states/all"

// Format lists aircraft.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Flights near %s\n", result.Query)
	if result.Address != "" {
		fmt.Fprintf(&b, "Place: %s (%.4f, %.4f) radius %d km\n", result.Address, result.Lat, result.Lon, result.Radius)
	}
	if result.Warning != "" {
		fmt.Fprintf(&b, "Warning: %s\n", result.Warning)
	}
	if result.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", result.Error)
		return b.String()
	}
	if len(result.Flights) == 0 {
		b.WriteString("No aircraft in this box.\n")
		return b.String()
	}
	for _, craft := range result.Flights {
		fmt.Fprintf(&b, "- %s %s (%s) %.4f, %.4f\n", craft.Callsign, craft.ICAO, craft.Country, craft.Latitude, craft.Longitude)
	}
	return b.String()
}
