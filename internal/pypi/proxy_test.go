package pypi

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
	"github.com/Daniel-park10/holdback/internal/store"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

type noMalware struct{}

func (noMalware) Lookup(ctx context.Context, eco, name string) (osv.Malicious, error) {
	return osv.Malicious{}, nil
}

func TestVersionAndProject(t *testing.T) {
	cases := []struct{ file, project, version string }{
		{"requests-2.32.3-py3-none-any.whl", "requests", "2.32.3"},
		{"requests-2.32.3.tar.gz", "requests", "2.32.3"},
		{"zope.interface-6.0.tar.gz", "zope-interface", "6.0"},
		{"typing_extensions-4.12.2-py3-none-any.whl", "typing-extensions", "4.12.2"},
		{"python-dateutil-2.9.0.post0.tar.gz", "python-dateutil", "2.9.0.post0"},
		{"garbage", "", ""},
	}
	for _, tc := range cases {
		if got := VersionFromFilename(tc.file); got != tc.version {
			t.Errorf("VersionFromFilename(%q) = %q, want %q", tc.file, got, tc.version)
		}
		if got := ProjectFromFilename(tc.file); got != tc.project {
			t.Errorf("ProjectFromFilename(%q) = %q, want %q", tc.file, got, tc.project)
		}
	}
}

func setup(t *testing.T) (*Proxy, *httptest.Server) {
	t.Helper()
	old := now.Add(-900 * time.Hour).Format(time.RFC3339)
	fresh := now.Add(-3 * time.Hour).Format(time.RFC3339)
	page := fmt.Sprintf(`{"meta":{"api-version":"1.1","_last-serial":123456},"name":"demo-pkg","versions":["1.0","2.0"],"files":[
	  {"filename":"demo_pkg-1.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/aa/bb/demo_pkg-1.0-py3-none-any.whl","hashes":{"sha256":"abc"},"upload-time":%q},
	  {"filename":"demo_pkg-1.0.tar.gz","url":"https://files.pythonhosted.org/packages/cc/dd/demo_pkg-1.0.tar.gz","hashes":{"sha256":"def"},"upload-time":%q},
	  {"filename":"demo_pkg-2.0-py3-none-any.whl","url":"https://files.pythonhosted.org/packages/ee/ff/demo_pkg-2.0-py3-none-any.whl","hashes":{"sha256":"123"},"upload-time":%q}
	]}`, old, old, fresh)
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/simple/demo-pkg/":
			w.Write([]byte(page))
		case strings.HasPrefix(r.URL.Path, "/packages/"):
			w.Write([]byte("file:" + r.URL.Path))
		default:
			http.NotFound(w, r)
		}
	}))
	st, err := store.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close(); up.Close() })
	g := &gate.Gate{Policies: st, OSV: noMalware{}, Exemptions: st, Recorder: st, Now: func() time.Time { return now }}
	p := New(g, "https://holdback.example")
	p.Index = up.URL + "/simple"
	p.Files = up.URL
	p.HTTP = http.DefaultClient
	return p, up
}

func TestProjectPageJSON(t *testing.T) {
	p, _ := setup(t)
	req := httptest.NewRequest(http.MethodGet, "/pypi/simple/demo-pkg/", nil)
	req.Header.Set("Accept", jsonType)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out page
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Files) != 2 {
		t.Fatalf("want the two 1.0 files, got %d", len(out.Files))
	}
	for _, f := range out.Files {
		if !strings.HasPrefix(f.URL, "https://holdback.example/pypi/files/packages/") {
			t.Errorf("file URL not rewritten: %s", f.URL)
		}
	}
	if len(out.Versions) != 1 || out.Versions[0] != "1.0" {
		t.Errorf("versions = %v, want [1.0]", out.Versions)
	}
}

func TestProjectPageHTML(t *testing.T) {
	p, _ := setup(t)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/simple/demo-pkg/", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "demo_pkg-1.0.tar.gz") || strings.Contains(body, "demo_pkg-2.0") {
		t.Fatalf("unexpected HTML page:\n%s", body)
	}
	if !strings.Contains(body, "#sha256=def") {
		t.Error("HTML links need the hash fragment")
	}
}

func TestNameIsNormalized(t *testing.T) {
	p, _ := setup(t)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/simple/Demo_Pkg/", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/pypi/simple/demo-pkg/" {
		t.Fatalf("got %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestFileDownload(t *testing.T) {
	p, _ := setup(t)
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/files/packages/cc/dd/demo_pkg-1.0.tar.gz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "file:/packages/cc/dd/demo_pkg-1.0.tar.gz" {
		t.Fatalf("allowed file: %d %q", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/files/packages/aa/bb/demo_pkg-1.0-py3-none-any.whl.metadata", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("PEP 658 metadata of an allowed file: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/files/packages/ee/ff/demo_pkg-2.0-py3-none-any.whl.metadata", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PEP 658 metadata of a held-back file: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/files/packages/ee/ff/demo_pkg-2.0-py3-none-any.whl", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("held-back file: status %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pypi/files/packages/../../etc/passwd", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("path traversal: status %d", rec.Code)
	}
}
