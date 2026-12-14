// Package pypi serves a filtered PyPI simple index (PEP 503 and PEP 691).
// Files of blocked versions are left out of project pages and refused on
// download.
package pypi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Daniel-park10/holdback/internal/cache"
	"github.com/Daniel-park10/holdback/internal/gate"
	"github.com/Daniel-park10/holdback/internal/policy"
)

const (
	// Ecosystem is the OSV ecosystem name for PyPI.
	Ecosystem   = "PyPI"
	jsonType    = "application/vnd.pypi.simple.v1+json"
	maxPage     = 32 << 20
	filesPrefix = "/files/"
)

// Proxy is a PyPI simple-index proxy mounted under Prefix (for example "/pypi").
type Proxy struct {
	Index     string // https://pypi.org/simple
	Files     string // https://files.pythonhosted.org
	Prefix    string
	HTTP      *http.Client
	Gate      *gate.Gate
	PublicURL string
	Log       *slog.Logger

	cache *cache.TTL[*page]
}

// New returns a proxy for the public PyPI.
func New(g *gate.Gate, publicURL string) *Proxy {
	return &Proxy{
		Index:     "https://pypi.org/simple",
		Files:     "https://files.pythonhosted.org",
		Prefix:    "/pypi",
		HTTP:      &http.Client{Timeout: 60 * time.Second},
		Gate:      g,
		PublicURL: strings.TrimRight(publicURL, "/"),
		cache:     cache.NewTTL[*page](5*time.Minute, 2000),
	}
}

type file struct {
	Filename       string            `json:"filename"`
	URL            string            `json:"url"`
	Hashes         map[string]string `json:"hashes"`
	RequiresPython *string           `json:"requires-python,omitempty"`
	UploadTime     string            `json:"upload-time,omitempty"`
	Yanked         json.RawMessage   `json:"yanked,omitempty"`
	CoreMetadata   json.RawMessage   `json:"core-metadata,omitempty"`
	DistInfo       json.RawMessage   `json:"dist-info-metadata,omitempty"`
	Size           *int64            `json:"size,omitempty"`
	Provenance     json.RawMessage   `json:"provenance,omitempty"`
}

type page struct {
	Meta     map[string]any `json:"meta"`
	Name     string         `json:"name"`
	Files    []file         `json:"files"`
	Versions []string       `json:"versions,omitempty"`
}

var validProject = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// ServeHTTP handles /simple/<project>/ and /files/<path>.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "this index is read-only", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, p.Prefix)
	switch {
	case strings.HasPrefix(rest, "/simple/"):
		project := strings.Trim(strings.TrimPrefix(rest, "/simple/"), "/")
		if project == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!DOCTYPE html><html><body><p>Request /simple/&lt;project&gt;/ for a project page.</p></body></html>")
			return
		}
		if !validProject.MatchString(project) {
			http.Error(w, "bad project name", http.StatusNotFound)
			return
		}
		normalized := policy.NormalizeName(Ecosystem, project)
		if project != normalized {
			http.Redirect(w, r, p.Prefix+"/simple/"+normalized+"/", http.StatusMovedPermanently)
			return
		}
		p.serveProject(w, r, normalized)
	case strings.HasPrefix(rest, filesPrefix):
		p.serveFile(w, r, strings.TrimPrefix(rest, filesPrefix))
	default:
		http.NotFound(w, r)
	}
}

func (p *Proxy) fetch(ctx context.Context, project string) (*page, int, error) {
	if pg, ok := p.cache.Get(project); ok {
		return pg, http.StatusOK, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Index+"/"+url.PathEscape(project)+"/", nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", jsonType)
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, resp.StatusCode, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream: %w", err)
	}
	if len(data) > maxPage {
		return nil, http.StatusBadGateway, errors.New("project page too large")
	}
	var pg page
	if err := json.Unmarshal(data, &pg); err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("parse project page: %w", err)
	}
	p.cache.Put(project, &pg)
	return &pg, http.StatusOK, nil
}

// VersionFromFilename returns the version part of a wheel or sdist name.
func VersionFromFilename(filename string) string {
	switch {
	case strings.HasSuffix(filename, ".whl"):
		parts := strings.Split(strings.TrimSuffix(filename, ".whl"), "-")
		if len(parts) >= 5 {
			return parts[1]
		}
	case strings.HasSuffix(filename, ".egg"):
		parts := strings.Split(strings.TrimSuffix(filename, ".egg"), "-")
		if len(parts) >= 2 {
			return parts[1]
		}
	default:
		base := filename
		for _, ext := range []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip"} {
			if strings.HasSuffix(base, ext) {
				base = strings.TrimSuffix(base, ext)
				break
			}
		}
		if i := strings.LastIndex(base, "-"); i > 0 {
			return base[i+1:]
		}
	}
	return ""
}

// ProjectFromFilename returns the normalized project name of a distribution file.
func ProjectFromFilename(filename string) string {
	v := VersionFromFilename(filename)
	if v == "" {
		return ""
	}
	if strings.HasSuffix(filename, ".whl") || strings.HasSuffix(filename, ".egg") {
		return policy.NormalizeName(Ecosystem, strings.SplitN(filename, "-", 2)[0])
	}
	i := strings.LastIndex(filename, "-"+v)
	if i <= 0 {
		return ""
	}
	return policy.NormalizeName(Ecosystem, filename[:i])
}

// facts groups files by version. A version counts as published when its
// first file was uploaded.
func facts(project string, pg *page) []policy.Version {
	byVersion := map[string]*policy.Version{}
	for _, f := range pg.Files {
		ver := VersionFromFilename(f.Filename)
		if ver == "" {
			continue
		}
		v, ok := byVersion[ver]
		if !ok {
			v = &policy.Version{Ecosystem: Ecosystem, Package: project, Version: ver}
			byVersion[ver] = v
		}
		if t, err := time.Parse(time.RFC3339, f.UploadTime); err == nil {
			if v.Published.IsZero() || t.Before(v.Published) {
				v.Published = t
			}
		}
	}
	out := make([]policy.Version, 0, len(byVersion))
	for _, v := range byVersion {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Published.Before(out[j].Published) })
	return out
}

func (p *Proxy) serveProject(w http.ResponseWriter, r *http.Request, project string) {
	pg, status, err := p.fetch(r.Context(), project)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	vs := facts(project, pg)
	decisions := p.Gate.Decide(r.Context(), Ecosystem, project, vs)
	for _, v := range vs {
		if d := decisions[v.Version]; !d.Allowed || d.Exempted {
			p.Gate.Record(r.Context(), v, d)
		}
	}

	base := p.base(r)
	out := page{Meta: map[string]any{"api-version": "1.1"}, Name: pg.Name}
	keep := map[string]bool{}
	for _, f := range pg.Files {
		ver := VersionFromFilename(f.Filename)
		d, ok := decisions[ver]
		if ver == "" || !ok || !d.Allowed {
			continue
		}
		if u, err := url.Parse(f.URL); err == nil && strings.EqualFold(u.Host, "files.pythonhosted.org") {
			rewritten := base + filesPrefix + strings.TrimPrefix(u.Path, "/")
			if u.Fragment != "" {
				rewritten += "#" + u.Fragment
			}
			f.URL = rewritten
		}
		out.Files = append(out.Files, f)
		keep[ver] = true
	}
	for _, v := range pg.Versions {
		if keep[v] {
			out.Versions = append(out.Versions, v)
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	if wantsJSON(r.Header.Get("Accept")) {
		w.Header().Set("Content-Type", jsonType)
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	writeHTML(w, out)
}

func wantsJSON(accept string) bool {
	return strings.Contains(accept, jsonType) || strings.Contains(accept, "application/vnd.pypi.simple.latest+json")
}

func writeHTML(w io.Writer, pg page) {
	fmt.Fprintf(w, "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for %s</title></head><body>\n<h1>Links for %s</h1>\n", html.EscapeString(pg.Name), html.EscapeString(pg.Name))
	for _, f := range pg.Files {
		href := f.URL
		if !strings.Contains(href, "#") {
			if h, ok := f.Hashes["sha256"]; ok {
				href += "#sha256=" + h
			}
		}
		attrs := ""
		if f.RequiresPython != nil && *f.RequiresPython != "" {
			attrs += fmt.Sprintf(" data-requires-python=\"%s\"", html.EscapeString(*f.RequiresPython))
		}
		if len(f.Yanked) > 0 && string(f.Yanked) != "false" {
			reason := ""
			_ = json.Unmarshal(f.Yanked, &reason)
			attrs += fmt.Sprintf(" data-yanked=\"%s\"", html.EscapeString(reason))
		}
		fmt.Fprintf(w, "<a href=\"%s\"%s>%s</a><br/>\n", html.EscapeString(href), attrs, html.EscapeString(f.Filename))
	}
	fmt.Fprint(w, "</body></html>\n")
}

func (p *Proxy) serveFile(w http.ResponseWriter, r *http.Request, path string) {
	if path == "" || strings.Contains(path, "..") {
		http.NotFound(w, r)
		return
	}
	filename := path[strings.LastIndex(path, "/")+1:]
	// PEP 658: pip fetches "<file>.metadata" next to a distribution file.
	// It belongs to the same version, so the same decision applies.
	filename = strings.TrimSuffix(filename, ".metadata")
	project := ProjectFromFilename(filename)
	version := VersionFromFilename(filename)
	if project == "" || version == "" {
		http.Error(w, "unrecognised distribution file name", http.StatusNotFound)
		return
	}
	pg, status, err := p.fetch(r.Context(), project)
	if err != nil {
		http.Error(w, err.Error(), status)
		return
	}
	var target *policy.Version
	vs := facts(project, pg)
	for i := range vs {
		if vs[i].Version == version {
			target = &vs[i]
			break
		}
	}
	if target == nil {
		http.Error(w, "file is not listed for "+project, http.StatusNotFound)
		return
	}
	d := p.Gate.Decide(r.Context(), Ecosystem, project, []policy.Version{*target})[version]
	p.Gate.Record(r.Context(), *target, d)
	if !d.Allowed {
		http.Error(w, fmt.Sprintf("%s %s is held back by policy: %s", project, version, strings.Join(d.Reasons, ", ")), http.StatusForbidden)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.Files+"/"+path, nil)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Content-Length", "ETag", "Last-Modified"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) base(r *http.Request) string {
	if p.PublicURL != "" {
		return p.PublicURL + p.Prefix
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host + p.Prefix
}
