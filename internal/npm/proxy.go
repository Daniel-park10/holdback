// Package npm serves a filtered view of an npm registry. Blocked versions are
// removed from package metadata and their tarballs are refused.
package npm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/Daniel-park10/holdback/internal/cache"
	"github.com/Daniel-park10/holdback/internal/gate"
	"github.com/Daniel-park10/holdback/internal/policy"
)

const (
	// Ecosystem is the OSV ecosystem name for npm.
	Ecosystem      = "npm"
	maxPackument   = 64 << 20
	installScripts = "preinstall install postinstall"
)

// Proxy is an npm registry proxy mounted under Prefix (for example "/npm").
type Proxy struct {
	Upstream string // https://registry.npmjs.org
	Prefix   string
	HTTP     *http.Client
	Gate     *gate.Gate
	// PublicURL is the base clients use to reach this server. When empty it
	// is taken from the request.
	PublicURL string
	Log       *slog.Logger

	cache *cache.TTL[*packument]
}

// New returns a proxy for the public npm registry.
func New(g *gate.Gate, publicURL string) *Proxy {
	return &Proxy{
		Upstream:  "https://registry.npmjs.org",
		Prefix:    "/npm",
		HTTP:      &http.Client{Timeout: 60 * time.Second},
		Gate:      g,
		PublicURL: strings.TrimRight(publicURL, "/"),
		cache:     cache.NewTTL[*packument](5*time.Minute, 2000),
	}
}

type packument struct {
	raw      map[string]json.RawMessage
	versions map[string]map[string]json.RawMessage
	times    map[string]string
	distTags map[string]string
}

// ServeHTTP handles package metadata and tarball requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "this registry is read-only")
		return
	}
	rest := strings.TrimPrefix(r.URL.EscapedPath(), p.Prefix)
	rest = strings.TrimPrefix(rest, "/")
	name, tarball, err := splitPath(rest)
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if tarball != "" {
		p.serveTarball(w, r, name, tarball)
		return
	}
	p.serveMetadata(w, r, name)
}

// splitPath turns "@scope%2fname", "@scope/name", "name" or
// "<name>/-/<file>.tgz" into the package name and the tarball file name.
func splitPath(rest string) (name, tarball string, err error) {
	unescaped, err := url.PathUnescape(rest)
	if err != nil {
		return "", "", errors.New("bad package path")
	}
	if i := strings.Index(unescaped, "/-/"); i >= 0 {
		name, tarball = unescaped[:i], unescaped[i+3:]
		if tarball == "" || strings.Contains(tarball, "/") || !strings.HasSuffix(tarball, ".tgz") {
			return "", "", errors.New("bad tarball path")
		}
	} else {
		name = unescaped
	}
	if !validName(name) {
		return "", "", errors.New("bad package name")
	}
	return name, tarball, nil
}

func validName(name string) bool {
	if name == "" || len(name) > 214 || strings.Contains(name, "..") {
		return false
	}
	if strings.HasPrefix(name, "@") {
		parts := strings.Split(name, "/")
		return len(parts) == 2 && len(parts[0]) > 1 && parts[1] != ""
	}
	return !strings.Contains(name, "/")
}

func upstreamPath(name string) string {
	if strings.HasPrefix(name, "@") {
		return "@" + url.PathEscape(strings.TrimPrefix(name, "@"))
	}
	return url.PathEscape(name)
}

func (p *Proxy) fetch(ctx context.Context, name string) (*packument, int, error) {
	if pk, ok := p.cache.Get(name); ok {
		return pk, http.StatusOK, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Upstream+"/"+upstreamPath(name), nil)
	if err != nil {
		return nil, 0, err
	}
	// The abbreviated document has no publish times, so always ask for the full one.
	req.Header.Set("Accept", "application/json")
	resp, err := p.HTTP.Do(req)
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, resp.StatusCode, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPackument+1))
	if err != nil {
		return nil, http.StatusBadGateway, fmt.Errorf("upstream: %w", err)
	}
	if len(data) > maxPackument {
		return nil, http.StatusBadGateway, errors.New("package metadata too large")
	}
	pk, err := parsePackument(data)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	p.cache.Put(name, pk)
	return pk, http.StatusOK, nil
}

func parsePackument(data []byte) (*packument, error) {
	pk := &packument{}
	if err := json.Unmarshal(data, &pk.raw); err != nil {
		return nil, fmt.Errorf("parse metadata: %w", err)
	}
	if v, ok := pk.raw["versions"]; ok {
		if err := json.Unmarshal(v, &pk.versions); err != nil {
			return nil, fmt.Errorf("parse versions: %w", err)
		}
	}
	if v, ok := pk.raw["time"]; ok {
		_ = json.Unmarshal(v, &pk.times)
	}
	if v, ok := pk.raw["dist-tags"]; ok {
		_ = json.Unmarshal(v, &pk.distTags)
	}
	return pk, nil
}

// facts turns registry metadata into policy input, ordered by publish time.
func facts(name string, pk *packument) []policy.Version {
	out := make([]policy.Version, 0, len(pk.versions))
	for ver, doc := range pk.versions {
		v := policy.Version{Ecosystem: Ecosystem, Package: name, Version: ver}
		if t, err := time.Parse(time.RFC3339, pk.times[ver]); err == nil {
			v.Published = t
		}
		v.HasInstallScript = hasInstallScript(doc)
		if d, ok := doc["deprecated"]; ok {
			var s string
			if json.Unmarshal(d, &s) == nil && s != "" {
				v.Deprecated = true
			}
		}
		out = append(out, v)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Published.Equal(out[j].Published) {
			return out[i].Published.Before(out[j].Published)
		}
		return out[i].Version < out[j].Version
	})
	for i := 1; i < len(out); i++ {
		out[i].PrevInstallScript = out[i-1].HasInstallScript
	}
	if len(out) > 0 {
		// The first version has nothing to compare with; it is not "new".
		out[0].PrevInstallScript = out[0].HasInstallScript
	}
	return out
}

func hasInstallScript(doc map[string]json.RawMessage) bool {
	if g, ok := doc["gypfile"]; ok && string(g) == "true" {
		return true
	}
	var scripts map[string]string
	if s, ok := doc["scripts"]; ok && json.Unmarshal(s, &scripts) == nil {
		for _, k := range strings.Fields(installScripts) {
			if strings.TrimSpace(scripts[k]) != "" {
				return true
			}
		}
	}
	return false
}

func (p *Proxy) serveMetadata(w http.ResponseWriter, r *http.Request, name string) {
	pk, status, err := p.fetch(r.Context(), name)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	vs := facts(name, pk)
	decisions := p.Gate.Decide(r.Context(), Ecosystem, name, vs)

	versions := map[string]json.RawMessage{}
	times := map[string]string{}
	for _, k := range []string{"created", "modified"} {
		if t, ok := pk.times[k]; ok {
			times[k] = t
		}
	}
	base := p.base(r)
	var allowed []string
	for _, v := range vs {
		d := decisions[v.Version]
		// Exempted versions are recorded too, so the audit log shows that
		// the exemption was used.
		if !d.Allowed || d.Exempted {
			p.Gate.Record(r.Context(), v, d)
		}
		if !d.Allowed {
			continue
		}
		doc := rewriteTarball(pk.versions[v.Version], base, name)
		raw, err := json.Marshal(doc)
		if err != nil {
			continue
		}
		versions[v.Version] = raw
		if t, ok := pk.times[v.Version]; ok {
			times[v.Version] = t
		}
		allowed = append(allowed, v.Version)
	}
	if len(allowed) == 0 && len(vs) > 0 {
		writeError(w, http.StatusForbidden, fmt.Sprintf("every version of %s is held back by policy", name))
		return
	}

	out := make(map[string]json.RawMessage, len(pk.raw))
	for k, v := range pk.raw {
		out[k] = v
	}
	out["versions"] = mustJSON(versions)
	out["time"] = mustJSON(times)
	out["dist-tags"] = mustJSON(distTags(pk.distTags, allowed))

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(out)
}

// distTags keeps tags that point at allowed versions and moves "latest" to
// the highest allowed stable version when its own target is held back.
func distTags(tags map[string]string, allowed []string) map[string]string {
	ok := map[string]bool{}
	for _, v := range allowed {
		ok[v] = true
	}
	out := map[string]string{}
	for tag, v := range tags {
		if ok[v] {
			out[tag] = v
		}
	}
	if _, has := out["latest"]; !has {
		best := ""
		for _, v := range allowed {
			sv := "v" + v
			if !semver.IsValid(sv) || semver.Prerelease(sv) != "" {
				continue
			}
			if best == "" || semver.Compare(sv, "v"+best) > 0 {
				best = v
			}
		}
		if best != "" {
			out["latest"] = best
		}
	}
	return out
}

func rewriteTarball(doc map[string]json.RawMessage, base, name string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(doc))
	for k, v := range doc {
		out[k] = v
	}
	var dist map[string]json.RawMessage
	if d, ok := doc["dist"]; ok && json.Unmarshal(d, &dist) == nil {
		var tarball string
		if t, ok := dist["tarball"]; ok && json.Unmarshal(t, &tarball) == nil {
			if i := strings.LastIndex(tarball, "/-/"); i >= 0 {
				dist["tarball"] = mustJSON(base + "/" + upstreamPath(name) + "/-/" + tarball[i+3:])
				out["dist"] = mustJSON(dist)
			}
		}
	}
	return out
}

func (p *Proxy) serveTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	short := name
	if i := strings.LastIndex(name, "/"); i >= 0 {
		short = name[i+1:]
	}
	version := strings.TrimSuffix(strings.TrimPrefix(file, short+"-"), ".tgz")
	if version == file || version == "" {
		writeError(w, http.StatusNotFound, "tarball name does not match the package")
		return
	}
	pk, status, err := p.fetch(r.Context(), name)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	var target *policy.Version
	vs := facts(name, pk)
	for i := range vs {
		if vs[i].Version == version {
			target = &vs[i]
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "unknown version "+version)
		return
	}
	d := p.Gate.Decide(r.Context(), Ecosystem, name, []policy.Version{*target})[version]
	p.Gate.Record(r.Context(), *target, d)
	if !d.Allowed {
		writeError(w, http.StatusForbidden, fmt.Sprintf("%s@%s is held back by policy: %s", name, version, strings.Join(d.Reasons, ", ")))
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.Upstream+"/"+upstreamPath(name)+"/-/"+url.PathEscape(file), nil)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream: "+err.Error())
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

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
