// Package osv looks up malicious-package advisories (MAL- ids) on osv.dev.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const maxResponse = 16 << 20

// Malicious says which versions of one package OSV marks as malicious.
type Malicious struct {
	// All holds advisories that cover every version of the package.
	All []string
	// ByVersion holds advisories that list exact versions.
	ByVersion map[string][]string
}

// IDs returns the advisories that apply to version v.
func (m Malicious) IDs(v string) []string {
	out := append([]string(nil), m.All...)
	return append(out, m.ByVersion[v]...)
}

// Client queries osv.dev and caches the answer per package.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	TTL     time.Duration

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	m       Malicious
	fetched time.Time
}

// New returns a client for https://api.osv.dev with a one hour cache.
func New(httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &Client{BaseURL: "https://api.osv.dev", HTTP: httpClient, TTL: time.Hour, cache: map[string]entry{}}
}

type query struct {
	Package   pkg    `json:"package"`
	PageToken string `json:"page_token,omitempty"`
}

type pkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type response struct {
	Vulns []struct {
		ID       string `json:"id"`
		Affected []struct {
			Package  pkg      `json:"package"`
			Versions []string `json:"versions"`
			Ranges   []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

// Lookup returns the malicious advisories for a package. ecosystem is the
// OSV name: "npm" or "PyPI". A failed lookup returns an error; callers decide
// whether to fail open or closed.
func (c *Client) Lookup(ctx context.Context, ecosystem, name string) (Malicious, error) {
	key := ecosystem + "\x00" + name
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && time.Since(e.fetched) < c.TTL {
		c.mu.Unlock()
		return e.m, nil
	}
	c.mu.Unlock()

	m := Malicious{ByVersion: map[string][]string{}}
	token := ""
	for page := 0; page < 20; page++ {
		body, err := json.Marshal(query{Package: pkg{Name: name, Ecosystem: ecosystem}, PageToken: token})
		if err != nil {
			return Malicious{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/query", bytes.NewReader(body))
		if err != nil {
			return Malicious{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return Malicious{}, fmt.Errorf("osv query: %w", err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
		resp.Body.Close()
		if err != nil {
			return Malicious{}, fmt.Errorf("osv query: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			return Malicious{}, fmt.Errorf("osv query: HTTP %d", resp.StatusCode)
		}
		var r response
		if err := json.Unmarshal(data, &r); err != nil {
			return Malicious{}, fmt.Errorf("osv query: %w", err)
		}
		for _, v := range r.Vulns {
			if !strings.HasPrefix(v.ID, "MAL-") {
				continue
			}
			for _, a := range v.Affected {
				if !strings.EqualFold(a.Package.Name, name) {
					continue
				}
				if coversEverything(a.Ranges) {
					m.All = appendUnique(m.All, v.ID)
				}
				for _, ver := range a.Versions {
					m.ByVersion[ver] = appendUnique(m.ByVersion[ver], v.ID)
				}
			}
		}
		if r.NextPageToken == "" {
			break
		}
		token = r.NextPageToken
	}

	c.mu.Lock()
	c.cache[key] = entry{m: m, fetched: time.Now()}
	c.mu.Unlock()
	return m, nil
}

// coversEverything reports a range that starts at "0" and is never fixed,
// the usual shape of a malicious-package record.
func coversEverything(ranges []struct {
	Events []map[string]string `json:"events"`
}) bool {
	for _, r := range ranges {
		introducedZero, closed := false, false
		for _, e := range r.Events {
			if e["introduced"] == "0" {
				introducedZero = true
			}
			if e["fixed"] != "" || e["last_affected"] != "" || e["limit"] != "" {
				closed = true
			}
		}
		if introducedZero && !closed {
			return true
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
