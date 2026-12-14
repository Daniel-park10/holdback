// Package config reads settings from the environment.
package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Config is the runtime configuration.
type Config struct {
	Addr        string // HOLDBACK_ADDR, default ":8080"
	DBPath      string // HOLDBACK_DB, default "holdback.db"
	AdminToken  string // HOLDBACK_ADMIN_TOKEN, admin API is off when empty
	PublicURL   string // HOLDBACK_PUBLIC_URL, e.g. https://holdback.example.com
	NPMUpstream string // HOLDBACK_NPM_UPSTREAM
	PyPIIndex   string // HOLDBACK_PYPI_INDEX
	PyPIFiles   string // HOLDBACK_PYPI_FILES
	OSVURL      string // HOLDBACK_OSV_URL
	LogLevel    string // HOLDBACK_LOG_LEVEL: debug, info, warn, error
}

// Load reads the environment and checks the values.
func Load() (Config, error) {
	c := Config{
		Addr:        env("HOLDBACK_ADDR", ":8080"),
		DBPath:      env("HOLDBACK_DB", "holdback.db"),
		AdminToken:  os.Getenv("HOLDBACK_ADMIN_TOKEN"),
		PublicURL:   strings.TrimRight(os.Getenv("HOLDBACK_PUBLIC_URL"), "/"),
		NPMUpstream: strings.TrimRight(env("HOLDBACK_NPM_UPSTREAM", "https://registry.npmjs.org"), "/"),
		PyPIIndex:   strings.TrimRight(env("HOLDBACK_PYPI_INDEX", "https://pypi.org/simple"), "/"),
		PyPIFiles:   strings.TrimRight(env("HOLDBACK_PYPI_FILES", "https://files.pythonhosted.org"), "/"),
		OSVURL:      strings.TrimRight(env("HOLDBACK_OSV_URL", "https://api.osv.dev"), "/"),
		LogLevel:    env("HOLDBACK_LOG_LEVEL", "info"),
	}
	if c.AdminToken != "" && len(c.AdminToken) < 16 {
		return c, fmt.Errorf("HOLDBACK_ADMIN_TOKEN must be at least 16 characters")
	}
	for name, v := range map[string]string{
		"HOLDBACK_PUBLIC_URL":   c.PublicURL,
		"HOLDBACK_NPM_UPSTREAM": c.NPMUpstream,
		"HOLDBACK_PYPI_INDEX":   c.PyPIIndex,
		"HOLDBACK_PYPI_FILES":   c.PyPIFiles,
		"HOLDBACK_OSV_URL":      c.OSVURL,
	} {
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, fmt.Errorf("%s must be an http(s) URL", name)
		}
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return c, fmt.Errorf("HOLDBACK_LOG_LEVEL must be debug, info, warn or error")
	}
	return c, nil
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
