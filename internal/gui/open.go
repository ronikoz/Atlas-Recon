package gui

import (
	"os/exec"
	"runtime"
)

var (
	startCommand = func(name string, args ...string) error {
		return exec.Command(name, args...).Start()
	}
	runCommand = func(name string, args ...string) error {
		return exec.Command(name, args...).Run()
	}
)

func execCommand(name string, args ...string) error {
	return startCommand(name, args...)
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
	return openAppWindowWith(rawURL, runtime.GOOS, startCommand, runCommand)
}

func openAppWindowWith(rawURL, goos string, start, run func(string, ...string) error) bool {
	appArg := "--app=" + rawURL
	switch goos {
	case "darwin":
		// open exits immediately. Wait for that exit so a missing app does not
		// look like a successful launch.
		for _, app := range []string{"Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"} {
			if err := run("open", "-na", app, "--args", appArg, "--new-window"); err == nil {
				return true
			}
		}
	case "windows":
		for _, bin := range []string{"chrome", "msedge", "brave"} {
			if _, err := exec.LookPath(bin); err == nil && start(bin, appArg, "--new-window") == nil {
				return true
			}
		}
	default:
		for _, bin := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
			if _, err := exec.LookPath(bin); err == nil && start(bin, appArg, "--new-window") == nil {
				return true
			}
		}
	}
	return false
}
