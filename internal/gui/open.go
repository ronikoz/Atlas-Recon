package gui

import (
	"os/exec"
	"runtime"
)

func execCommand(name string, args ...string) error {
	return exec.Command(name, args...).Start()
}

// open prefers a borderless application window and falls back to the system browser.
func open(rawURL string) {
	if openAppWindow(rawURL) {
		return
	}
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd, args = "open", []string{rawURL}
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler", rawURL}
	default:
		cmd, args = "xdg-open", []string{rawURL}
	}
	_ = execCommand(cmd, args...)
}

func openAppWindow(rawURL string) bool {
	appArg := "--app=" + rawURL
	switch runtime.GOOS {
	case "darwin":
		for _, app := range []string{"Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"} {
			if err := execCommand("open", "-na", app, "--args", appArg, "--new-window"); err == nil {
				return true
			}
		}
	case "windows":
		for _, bin := range []string{"chrome", "msedge", "brave"} {
			if _, err := exec.LookPath(bin); err == nil && execCommand(bin, appArg, "--new-window") == nil {
				return true
			}
		}
	default:
		for _, bin := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
			if _, err := exec.LookPath(bin); err == nil && execCommand(bin, appArg, "--new-window") == nil {
				return true
			}
		}
	}
	return false
}
