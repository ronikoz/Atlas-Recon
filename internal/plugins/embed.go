package plugins

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Plugin scripts are no longer shipped. Lookups only succeed when a file
// is placed on disk beside the executable or in the old source path.

var (
	cacheDir string
	cacheMu  sync.Mutex
)

// CacheDir returns the OS-specific cache directory previously used for plugins.
func CacheDir() (string, error) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if cacheDir != "" {
		return cacheDir, nil
	}
	root, err := os.UserCacheDir()
	if err != nil || root == "" {
		return "", fmt.Errorf("cannot determine user cache directory")
	}
	cacheDir = filepath.Join(root, "atlas-recon", "plugins")
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return "", fmt.Errorf("create plugin cache directory: %w", err)
	}
	return cacheDir, nil
}

// GetPluginPath returns a plugin script from the source tree or beside the executable.
func GetPluginPath(name string) (string, error) {
	safeName := filepath.Base(name)
	if safeName == "." || safeName == "" || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid plugin name: %s", name)
	}
	candidates := []string{
		filepath.Join("plugins", "python", safeName),
		safeName,
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "plugins", "python", safeName))
	}
	for _, candidate := range candidates {
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("plugin not found: %s", name)
}

// ListPlugins returns script files in plugins/python when that directory exists.
func ListPlugins() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join("plugins", "python"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".py" {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}
