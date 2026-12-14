package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync/atomic"
	"testing"
)

func TestLookup(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var q query
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package.Name != "evil" || q.Package.Ecosystem != "npm" {
			t.Errorf("unexpected query %+v", q)
		}
		if q.PageToken == "" {
			w.Write([]byte(`{"vulns":[
			  {"id":"MAL-2025-1","affected":[{"package":{"name":"evil","ecosystem":"npm"},"versions":["1.0.1","1.0.2"]}]},
			  {"id":"GHSA-xxxx","affected":[{"package":{"name":"evil","ecosystem":"npm"},"versions":["0.9.0"]}]}
			],"next_page_token":"p2"}`))
			return
		}
		w.Write([]byte(`{"vulns":[
		  {"id":"MAL-2025-2","affected":[{"package":{"name":"evil","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]},
		  {"id":"MAL-2025-3","affected":[{"package":{"name":"evil","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"2.0.0"}]}]}]}
		]}`))
	}))
	defer srv.Close()

	c := New(srv.Client())
	c.BaseURL = srv.URL
	m, err := c.Lookup(context.Background(), "npm", "evil")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m.All, []string{"MAL-2025-2"}) {
		t.Errorf("All = %v, want [MAL-2025-2]", m.All)
	}
	got := m.IDs("1.0.1")
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"MAL-2025-1", "MAL-2025-2"}) {
		t.Errorf("IDs(1.0.1) = %v", got)
	}
	if ids := m.ByVersion["0.9.0"]; len(ids) != 0 {
		t.Errorf("a GHSA advisory must not count as malicious, got %v", ids)
	}
	if _, err := c.Lookup(context.Background(), "npm", "evil"); err != nil {
		t.Fatal(err)
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("expected 2 upstream calls (2 pages, then cached), got %d", n)
	}
}

func TestLookupError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := New(srv.Client())
	c.BaseURL = srv.URL
	if _, err := c.Lookup(context.Background(), "npm", "x"); err == nil {
		t.Fatal("expected an error for a 503")
	}
	if _, ok := c.cache["npm\x00x"]; ok {
		t.Error("a failed lookup must not be cached")
	}
}
