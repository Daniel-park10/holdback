package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Daniel-park10/holdback/internal/gate"
	"github.com/Daniel-park10/holdback/internal/osv"
	"github.com/Daniel-park10/holdback/internal/policy"
	"github.com/Daniel-park10/holdback/internal/store"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

type fakeOSV map[string][]string // version -> ids

func (f fakeOSV) Lookup(ctx context.Context, eco, name string) (osv.Malicious, error) {
	return osv.Malicious{ByVersion: f}, nil
}

func ts(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }

// upstream serves one package "demo" with four versions:
// 1.0.0 old, 1.1.0 old and adds a postinstall, 1.2.0 two hours old,
// 0.9.0 old but named in a malicious advisory.
func upstream(t *testing.T) *httptest.Server {
	t.Helper()
	doc := fmt.Sprintf(`{
	  "name": "demo",
	  "dist-tags": {"latest": "1.2.0", "beta": "1.2.0"},
	  "versions": {
	    "0.9.0": {"name":"demo","version":"0.9.0","dist":{"tarball":"https://registry.npmjs.org/demo/-/demo-0.9.0.tgz"}},
	    "1.0.0": {"name":"demo","version":"1.0.0","dist":{"tarball":"https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"}},
	    "1.1.0": {"name":"demo","version":"1.1.0","scripts":{"postinstall":"node steal.js"},"dist":{"tarball":"https://registry.npmjs.org/demo/-/demo-1.1.0.tgz"}},
	    "1.2.0": {"name":"demo","version":"1.2.0","dist":{"tarball":"https://registry.npmjs.org/demo/-/demo-1.2.0.tgz"}}
	  },
	  "time": {"created": %q, "modified": %q, "0.9.0": %q, "1.0.0": %q, "1.1.0": %q, "1.2.0": %q}
	}`, ts(900*time.Hour), ts(2*time.Hour), ts(900*time.Hour), ts(800*time.Hour), ts(700*time.Hour), ts(2*time.Hour))
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/demo":
			w.Write([]byte(doc))
		case "/demo/-/demo-1.0.0.tgz":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("tarball-bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
}

func newProxy(t *testing.T, up string) (*Proxy, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	g := &gate.Gate{Policies: st, OSV: fakeOSV{"0.9.0": {"MAL-2025-9"}}, Exemptions: st, Recorder: st, Now: func() time.Time { return now }}
	p := New(g, "https://holdback.example")
	p.Upstream = up
	p.HTTP = http.DefaultClient
	return p, st
}

func TestMetadataIsFiltered(t *testing.T) {
	up := upstream(t)
	defer up.Close()
	p, st := newProxy(t, up.URL)

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out struct {
		DistTags map[string]string                     `json:"dist-tags"`
		Versions map[string]map[string]json.RawMessage `json:"versions"`
		Time     map[string]string                     `json:"time"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Versions) != 1 || out.Versions["1.0.0"] == nil {
		t.Fatalf("only 1.0.0 should be served, got %v", keys(out.Versions))
	}
	if out.DistTags["latest"] != "1.0.0" {
		t.Errorf("latest = %q, want 1.0.0", out.DistTags["latest"])
	}
	if _, ok := out.DistTags["beta"]; ok {
		t.Error("a tag that points at a held-back version must be dropped")
	}
	if _, ok := out.Time["1.2.0"]; ok {
		t.Error("time entries of held-back versions must be dropped")
	}
	var dist struct{ Tarball string }
	_ = json.Unmarshal(out.Versions["1.0.0"]["dist"], &dist)
	if dist.Tarball != "https://holdback.example/npm/demo/-/demo-1.0.0.tgz" {
		t.Errorf("tarball not rewritten: %s", dist.Tarball)
	}

	blocked := true
	rows, _, err := st.Decisions(context.Background(), store.DecisionFilter{Blocked: &blocked})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"0.9.0": "malicious", "1.1.0": "new-install-script", "1.2.0": "cooldown"}
	if len(rows) != len(want) {
		t.Fatalf("recorded %d blocked versions, want %d: %+v", len(rows), len(want), rows)
	}
	for _, r := range rows {
		if got := strings.Join(r.Reasons, ","); got != want[r.Version] {
			t.Errorf("%s reasons = %q, want %q", r.Version, got, want[r.Version])
		}
	}
}

func TestTarball(t *testing.T) {
	up := upstream(t)
	defer up.Close()
	p, _ := newProxy(t, up.URL)

	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo/-/demo-1.0.0.tgz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "tarball-bytes" {
		t.Fatalf("allowed tarball: status %d body %q", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo/-/demo-1.2.0.tgz", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "cooldown") {
		t.Fatalf("held-back tarball: status %d body %s", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo/-/other-1.0.0.tgz", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("mismatched tarball name: status %d", rec.Code)
	}
}

func TestExemptionLetsVersionThrough(t *testing.T) {
	up := upstream(t)
	defer up.Close()
	p, st := newProxy(t, up.URL)
	if _, err := st.AddExemption(context.Background(), store.Exemption{Ecosystem: "npm", Package: "demo", Version: "1.2.0"}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo", nil))
	if !strings.Contains(rec.Body.String(), `"1.2.0"`) {
		t.Fatalf("exempted version is missing from the metadata: %d %s", rec.Code, rec.Body)
	}
	rows, _, err := st.Decisions(context.Background(), store.DecisionFilter{Query: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	var logged bool
	for _, r := range rows {
		if r.Version == "1.2.0" {
			logged = r.Allowed && r.Exempted
		}
	}
	if !logged {
		t.Errorf("metadata request did not log the exemption: %+v", rows)
	}

	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo/-/demo-1.2.0.tgz", nil))
	if rec.Code == http.StatusForbidden {
		t.Fatalf("exempted version was refused: %s", rec.Body)
	}
}

func TestEverythingHeldBack(t *testing.T) {
	up := upstream(t)
	defer up.Close()
	p, st := newProxy(t, up.URL)
	if err := st.SetPolicy(context.Background(), policy.Policy{CooldownHours: 24 * 365}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/npm/demo", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
}

func TestSplitPath(t *testing.T) {
	cases := []struct {
		in, name, tarball string
		ok                bool
	}{
		{"lodash", "lodash", "", true},
		{"@types%2fnode", "@types/node", "", true},
		{"@types/node", "@types/node", "", true},
		{"@types%2fnode/-/node-20.0.0.tgz", "@types/node", "node-20.0.0.tgz", true},
		{"a/b", "", "", false},
		{"..", "", "", false},
		{"x/-/../../etc.tgz", "", "", false},
	}
	for _, tc := range cases {
		name, tarball, err := splitPath(tc.in)
		if (err == nil) != tc.ok || name != tc.name || tarball != tc.tarball {
			t.Errorf("splitPath(%q) = %q, %q, %v", tc.in, name, tarball, err)
		}
	}
}

func TestReadOnly(t *testing.T) {
	p, _ := newProxy(t, "http://127.0.0.1:1")
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/npm/demo", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("publish should be refused, got %d", rec.Code)
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
