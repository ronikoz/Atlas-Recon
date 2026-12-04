// Package version reports the build identity embedded into the ct binary.
package version

// Set with -ldflags "-X github.com/ronikoz/atlas-recon/internal/version.Version=..."
var (
	Version = "0.8.0"
	Commit  = ""
	Date    = ""
)

// UserAgent is the HTTP User-Agent sent by native clients.
func UserAgent() string {
	if Version == "" {
		return "Atlas-Recon/dev"
	}
	return "Atlas-Recon/" + Version
}

// String is the human-readable version line.
func String() string {
	line := "Atlas-Recon " + Version
	if Commit != "" {
		line += " (" + Commit + ")"
	}
	if Date != "" {
		line += " built " + Date
	}
	return line
}
