package policy

import (
	"reflect"
	"testing"
	"time"
)

type exempt map[string]bool

func (e exempt) Exempt(eco, pkg, ver string) bool {
	return e[eco+"/"+pkg+"@"+ver] || e[eco+"/"+pkg+"@*"]
}

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	p := Policy{CooldownHours: 72, BlockMalicious: true, BlockNewInstallScripts: true, BlockDeprecated: true}
	cases := []struct {
		name string
		v    Version
		ex   Exemptions
		want Decision
	}{
		{"old and clean", Version{Package: "a", Published: now.Add(-100 * time.Hour)}, nil, Decision{Allowed: true}},
		{"inside cooldown", Version{Package: "a", Published: now.Add(-2 * time.Hour)}, nil, Decision{Reasons: []string{ReasonCooldown}}},
		{"exactly at the edge is allowed", Version{Package: "a", Published: now.Add(-72 * time.Hour)}, nil, Decision{Allowed: true}},
		{"unknown publish time is not held for cooldown", Version{Package: "a"}, nil, Decision{Allowed: true}},
		{"malicious", Version{Package: "a", Published: now.Add(-1000 * time.Hour), MaliciousIDs: []string{"MAL-2025-1"}}, nil, Decision{Reasons: []string{ReasonMalicious}}},
		{"new install script", Version{Package: "a", Published: now.Add(-100 * time.Hour), HasInstallScript: true}, nil, Decision{Reasons: []string{ReasonNewInstallScript}}},
		{"install script that was already there", Version{Package: "a", Published: now.Add(-100 * time.Hour), HasInstallScript: true, PrevInstallScript: true}, nil, Decision{Allowed: true}},
		{"deprecated", Version{Package: "a", Published: now.Add(-100 * time.Hour), Deprecated: true}, nil, Decision{Reasons: []string{ReasonDeprecated}}},
		{"several reasons are sorted", Version{Package: "a", Published: now.Add(-time.Hour), HasInstallScript: true, MaliciousIDs: []string{"MAL-1"}}, nil,
			Decision{Reasons: []string{ReasonCooldown, ReasonMalicious, ReasonNewInstallScript}}},
		{"exempted version passes cooldown", Version{Ecosystem: "npm", Package: "a", Version: "1.0.0", Published: now.Add(-time.Hour)}, exempt{"npm/a@1.0.0": true},
			Decision{Allowed: true, Exempted: true, Reasons: []string{ReasonCooldown}}},
		{"wildcard exemption", Version{Ecosystem: "npm", Package: "a", Version: "2.0.0", Published: now.Add(-time.Hour)}, exempt{"npm/a@*": true},
			Decision{Allowed: true, Exempted: true, Reasons: []string{ReasonCooldown}}},
		{"malicious is never exempted", Version{Ecosystem: "npm", Package: "a", Version: "1.0.0", MaliciousIDs: []string{"MAL-1"}}, exempt{"npm/a@*": true},
			Decision{Reasons: []string{ReasonMalicious}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Evaluate(tc.v, now, tc.ex)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("Evaluate() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEvaluateRulesOff(t *testing.T) {
	now := time.Now()
	v := Version{Published: now, HasInstallScript: true, Deprecated: true, MaliciousIDs: []string{"MAL-1"}}
	if d := (Policy{}).Evaluate(v, now, nil); !d.Allowed {
		t.Errorf("an empty policy should allow everything, got %+v", d)
	}
}

func TestNormalizeName(t *testing.T) {
	cases := map[[2]string]string{
		{"PyPI", "Django"}:         "django",
		{"PyPI", "zope.interface"}: "zope-interface",
		{"PyPI", "Foo__Bar-.baz"}:  "foo-bar-baz",
		{"npm", "@Scope/Name"}:     "@Scope/Name",
	}
	for in, want := range cases {
		if got := NormalizeName(in[0], in[1]); got != want {
			t.Errorf("NormalizeName(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}
