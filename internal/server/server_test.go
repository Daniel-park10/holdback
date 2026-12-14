package server

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Daniel-park10/holdback/internal/policy"
	"github.com/Daniel-park10/holdback/internal/store"
)

const token = "test-token-0123456789"

func newServer(t *testing.T, adminToken string) (http.Handler, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s := &Server{Store: st, NPM: http.NotFoundHandler(), PyPI: http.NotFoundHandler(), AdminToken: adminToken, Version: "test"}
	return s.Handler(), st
}

func do(h http.Handler, method, path, body, auth string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminAuth(t *testing.T) {
	h, _ := newServer(t, token)
	if rec := do(h, "GET", "/api/policy", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/policy", "", "wrong-token-123456789"); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/policy", "", token); rec.Code != http.StatusOK {
		t.Errorf("right token: %d", rec.Code)
	}
	off, _ := newServer(t, "")
	if rec := do(off, "GET", "/api/policy", "", token); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("admin API without a configured token: %d", rec.Code)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	h, _ := newServer(t, token)
	rec := do(h, "PUT", "/api/policy", `{"cooldown_hours":24,"block_malicious":true,"block_new_install_scripts":false,"block_deprecated":true}`, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}
	rec = do(h, "GET", "/api/policy", "", token)
	var p policy.Policy
	_ = json.Unmarshal(rec.Body.Bytes(), &p)
	if p.CooldownHours != 24 || p.BlockNewInstallScripts || !p.BlockDeprecated {
		t.Errorf("policy not saved: %+v", p)
	}
	if rec := do(h, "PUT", "/api/policy", `{"cooldown_hours":-1}`, token); rec.Code != http.StatusBadRequest {
		t.Errorf("negative cooldown accepted: %d", rec.Code)
	}
	if rec := do(h, "PUT", "/api/policy", `{"cooldown":5}`, token); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field accepted: %d", rec.Code)
	}
}

func TestExemptionsAndDecisions(t *testing.T) {
	h, st := newServer(t, token)
	rec := do(h, "POST", "/api/exemptions", `{"ecosystem":"PyPI","package":"Zope.Interface","version":"6.0","note":"checked by hand"}`, token)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", rec.Code, rec.Body)
	}
	var e store.Exemption
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if e.Package != "zope-interface" {
		t.Errorf("package name not normalized: %q", e.Package)
	}
	if !st.Exempt("PyPI", "zope_interface", "6.0") {
		t.Error("exemption not applied")
	}
	if rec := do(h, "POST", "/api/exemptions", `{"ecosystem":"maven","package":"x"}`, token); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown ecosystem accepted: %d", rec.Code)
	}
	if rec := do(h, "DELETE", "/api/exemptions/999", "", token); rec.Code != http.StatusNotFound {
		t.Errorf("delete missing: %d", rec.Code)
	}

	v := policy.Version{Ecosystem: "npm", Package: "left-pad", Version: "9.9.9", Published: time.Now()}
	_ = st.Record(context.Background(), v, policy.Decision{Reasons: []string{"cooldown"}})
	_ = st.Record(context.Background(), v, policy.Decision{Reasons: []string{"cooldown"}})
	rec = do(h, "GET", "/api/decisions?status=blocked&q=left", "", token)
	var out struct {
		Items []store.DecisionRow `json:"items"`
		Total int                 `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Total != 1 || out.Items[0].Hits != 2 {
		t.Errorf("decisions = %+v", out)
	}
	rec = do(h, "GET", "/api/stats", "", token)
	if !strings.Contains(rec.Body.String(), `"blocked_24h":1`) {
		t.Errorf("stats: %s", rec.Body)
	}
}

func TestHealthAndDashboard(t *testing.T) {
	h, _ := newServer(t, token)
	if rec := do(h, "GET", "/healthz", "", ""); rec.Code != http.StatusOK {
		t.Errorf("healthz: %d", rec.Code)
	}
	if rec := do(h, "GET", "/readyz", "", ""); rec.Code != http.StatusOK {
		t.Errorf("readyz: %d", rec.Code)
	}
	rec := do(h, "GET", "/decisions", "", "")
	if _, err := fs.Stat(uiFiles, "ui/index.html"); err != nil {
		// A plain `go test` on a fresh clone runs before `make web`.
		if rec.Code != http.StatusNotFound {
			t.Errorf("unbuilt dashboard should answer 404, got %d", rec.Code)
		}
	} else if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html") {
		t.Errorf("dashboard route should serve index.html: %d", rec.Code)
	}
	if rec := do(h, "GET", "/assets", "", ""); strings.Contains(rec.Body.String(), "<pre>") {
		t.Error("asset directory listing is exposed")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("dashboard is missing its CSP header")
	}
}
