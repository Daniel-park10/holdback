package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Daniel-park10/holdback/internal/policy"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPolicyPersistsAcrossRestarts(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "holdback.db")
	s := open(t, path)
	p, err := s.Policy(ctx)
	if err != nil || p != policy.Default() {
		t.Fatalf("fresh store policy = %+v, %v", p, err)
	}
	want := policy.Policy{CooldownHours: 12, BlockMalicious: true}
	if err := s.SetPolicy(ctx, want); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicy(ctx, policy.Policy{CooldownHours: 9000}); err == nil {
		t.Error("cooldown above one year accepted")
	}
	s.Close()

	s = open(t, path)
	defer s.Close()
	if got, _ := s.Policy(ctx); got != want {
		t.Errorf("after reopen policy = %+v, want %+v", got, want)
	}
}

func TestRecordCountsAndStats(t *testing.T) {
	ctx := context.Background()
	s := open(t, ":memory:")
	defer s.Close()

	blocked := policy.Version{Ecosystem: "npm", Package: "evil", Version: "1.0.1", Published: time.Now()}
	for i := 0; i < 3; i++ {
		if err := s.Record(ctx, blocked, policy.Decision{Reasons: []string{policy.ReasonMalicious, policy.ReasonCooldown}}); err != nil {
			t.Fatal(err)
		}
	}
	ok := policy.Version{Ecosystem: "PyPI", Package: "requests", Version: "2.32.0"}
	if err := s.Record(ctx, ok, policy.Decision{Allowed: true}); err != nil {
		t.Fatal(err)
	}

	no := false
	rows, total, err := s.Decisions(ctx, DecisionFilter{Blocked: &no})
	if err != nil || total != 1 || rows[0].Package != "requests" {
		t.Fatalf("allowed rows = %+v (%d), %v", rows, total, err)
	}
	yes := true
	rows, _, _ = s.Decisions(ctx, DecisionFilter{Blocked: &yes})
	if len(rows) != 1 || rows[0].Hits != 3 || len(rows[0].Reasons) != 2 {
		t.Fatalf("blocked rows = %+v", rows)
	}

	// LIKE wildcards in the search box are literal.
	if _, n, _ := s.Decisions(ctx, DecisionFilter{Query: "%"}); n != 0 {
		t.Errorf("search for %% matched %d rows", n)
	}

	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Blocked24h != 1 || st.Allowed24h != 1 || st.ByReason[policy.ReasonMalicious] != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestExemptions(t *testing.T) {
	ctx := context.Background()
	s := open(t, ":memory:")
	defer s.Close()

	e, err := s.AddExemption(ctx, Exemption{Ecosystem: "npm", Package: "lodash", Version: "*"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Exempt("npm", "lodash", "4.17.22") {
		t.Error("wildcard exemption did not match")
	}
	if s.Exempt("npm", "lodash-es", "4.17.22") {
		t.Error("exemption leaked to another package")
	}
	if _, err := s.AddExemption(ctx, Exemption{Ecosystem: "npm", Package: "lodash", Version: "*"}); err == nil {
		t.Error("duplicate exemption accepted")
	}
	if _, err := s.AddExemption(ctx, Exemption{Ecosystem: "cargo", Package: "serde"}); err == nil {
		t.Error("unknown ecosystem accepted")
	}
	if err := s.DeleteExemption(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if s.Exempt("npm", "lodash", "4.17.22") {
		t.Error("deleted exemption still applies")
	}
}
