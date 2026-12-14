// Package gate combines the policy, OSV and exemptions into one decision per
// package version, and records what it decided.
package gate

import (
	"context"
	"log/slog"
	"time"

	"github.com/Daniel-park10/holdback/internal/osv"
	"github.com/Daniel-park10/holdback/internal/policy"
)

// Recorder stores decisions for the audit log.
type Recorder interface {
	Record(ctx context.Context, v policy.Version, d policy.Decision) error
}

// MaliciousLookup is satisfied by *osv.Client.
type MaliciousLookup interface {
	Lookup(ctx context.Context, ecosystem, name string) (osv.Malicious, error)
}

// PolicySource returns the current policy. It is read on every request so a
// change from the dashboard applies at once.
type PolicySource interface {
	Policy(ctx context.Context) (policy.Policy, error)
}

// Gate decides and records.
type Gate struct {
	Policies   PolicySource
	OSV        MaliciousLookup
	Exemptions policy.Exemptions
	Recorder   Recorder
	Log        *slog.Logger
	Now        func() time.Time
}

// Decide evaluates every version of one package. ecosystem is the OSV name.
// When OSV cannot be reached the malicious check is skipped for this call
// (fail open) and a warning is logged; the cooldown still applies, and it
// is what catches a fresh malicious release before OSV knows about it.
func (g *Gate) Decide(ctx context.Context, ecosystem, name string, versions []policy.Version) map[string]policy.Decision {
	pol, err := g.Policies.Policy(ctx)
	if err != nil {
		g.logger().Error("loading policy, using defaults", "err", err)
		pol = policy.Default()
	}
	var mal osv.Malicious
	if pol.BlockMalicious && g.OSV != nil {
		m, err := g.OSV.Lookup(ctx, ecosystem, name)
		if err != nil {
			g.logger().Warn("osv lookup failed, malicious check skipped", "ecosystem", ecosystem, "package", name, "err", err)
		} else {
			mal = m
		}
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	t := now()
	out := make(map[string]policy.Decision, len(versions))
	for _, v := range versions {
		v.MaliciousIDs = mal.IDs(v.Version)
		out[v.Version] = pol.Evaluate(v, t, g.Exemptions)
	}
	return out
}

// Record stores one decision. Errors are logged, never returned to clients:
// a full disk must not break installs.
func (g *Gate) Record(ctx context.Context, v policy.Version, d policy.Decision) {
	if g.Recorder == nil {
		return
	}
	if err := g.Recorder.Record(ctx, v, d); err != nil {
		g.logger().Error("recording decision", "package", v.Package, "version", v.Version, "err", err)
	}
}

func (g *Gate) logger() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.Default()
}
