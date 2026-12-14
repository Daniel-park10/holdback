package config

import "testing"

func TestDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":8080" || c.NPMUpstream != "https://registry.npmjs.org" || c.AdminToken != "" {
		t.Errorf("defaults = %+v", c)
	}
}

func TestValidation(t *testing.T) {
	cases := map[string][2]string{
		"short token":      {"HOLDBACK_ADMIN_TOKEN", "short"},
		"bad public URL":   {"HOLDBACK_PUBLIC_URL", "holdback.example.com"},
		"file upstream":    {"HOLDBACK_NPM_UPSTREAM", "file:///etc/passwd"},
		"unknown loglevel": {"HOLDBACK_LOG_LEVEL", "verbose"},
	}
	for name, kv := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(kv[0], kv[1])
			if _, err := Load(); err == nil {
				t.Errorf("%s=%q was accepted", kv[0], kv[1])
			}
		})
	}
}

func TestTrailingSlashesAreTrimmed(t *testing.T) {
	t.Setenv("HOLDBACK_PUBLIC_URL", "https://holdback.example.com/")
	t.Setenv("HOLDBACK_ADMIN_TOKEN", "0123456789abcdef")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://holdback.example.com" {
		t.Errorf("PublicURL = %q", c.PublicURL)
	}
}
