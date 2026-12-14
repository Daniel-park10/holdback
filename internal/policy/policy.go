// Package policy decides whether a single package version may be installed.
package policy

import (
	"sort"
	"strings"
	"time"
)

// Reason codes stored with every blocked decision.
const (
	ReasonCooldown         = "cooldown"
	ReasonMalicious        = "malicious"
	ReasonNewInstallScript = "new-install-script"
	ReasonDeprecated       = "deprecated"
)

// Policy is the set of rules applied to every version the proxy serves.
type Policy struct {
	// CooldownHours holds back versions younger than this. 0 disables it.
	CooldownHours int `json:"cooldown_hours"`
	// BlockMalicious holds back versions named in an OSV malicious-package
	// advisory (ids starting with MAL-).
	BlockMalicious bool `json:"block_malicious"`
	// BlockNewInstallScripts holds back an npm version that adds an install
	// script (preinstall, install, postinstall) the previous version did not have.
	BlockNewInstallScripts bool `json:"block_new_install_scripts"`
	// BlockDeprecated holds back versions their maintainers marked deprecated.
	BlockDeprecated bool `json:"block_deprecated"`
}

// Default is the policy a fresh install starts with.
func Default() Policy {
	return Policy{CooldownHours: 72, BlockMalicious: true, BlockNewInstallScripts: true, BlockDeprecated: false}
}

// Version is what the proxy knows about one version from the registry and OSV.
type Version struct {
	Ecosystem         string
	Package           string
	Version           string
	Published         time.Time // zero when the registry did not say
	HasInstallScript  bool
	PrevInstallScript bool // the previous version (by publish time) had one
	Deprecated        bool
	MaliciousIDs      []string
}

// Decision is the outcome for one version.
type Decision struct {
	Allowed bool     `json:"allowed"`
	Reasons []string `json:"reasons,omitempty"`
	// Exempted is true when a rule matched but an exemption let it through.
	Exempted bool `json:"exempted,omitempty"`
}

// Exemptions lets a team allow a package (any version) or one exact version.
type Exemptions interface {
	Exempt(ecosystem, pkg, version string) bool
}

// Evaluate applies p to v at time now.
func (p Policy) Evaluate(v Version, now time.Time, ex Exemptions) Decision {
	var reasons []string
	if p.BlockMalicious && len(v.MaliciousIDs) > 0 {
		reasons = append(reasons, ReasonMalicious)
	}
	if p.CooldownHours > 0 && !v.Published.IsZero() &&
		now.Sub(v.Published) < time.Duration(p.CooldownHours)*time.Hour {
		reasons = append(reasons, ReasonCooldown)
	}
	if p.BlockNewInstallScripts && v.HasInstallScript && !v.PrevInstallScript {
		reasons = append(reasons, ReasonNewInstallScript)
	}
	if p.BlockDeprecated && v.Deprecated {
		reasons = append(reasons, ReasonDeprecated)
	}
	if len(reasons) == 0 {
		return Decision{Allowed: true}
	}
	sort.Strings(reasons)
	// A malicious version is never exempted: an exemption is meant for
	// "we know this release is fine", and OSV says it is not.
	if ex != nil && !contains(reasons, ReasonMalicious) && ex.Exempt(v.Ecosystem, v.Package, v.Version) {
		return Decision{Allowed: true, Reasons: reasons, Exempted: true}
	}
	return Decision{Allowed: false, Reasons: reasons}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// NormalizeName returns the comparison form of a package name for an
// ecosystem. PyPI names are case and separator insensitive (PEP 503).
func NormalizeName(ecosystem, name string) string {
	name = strings.TrimSpace(name)
	if strings.EqualFold(ecosystem, "pypi") {
		name = strings.ToLower(name)
		var b strings.Builder
		prevSep := false
		for _, r := range name {
			if r == '-' || r == '_' || r == '.' {
				if !prevSep {
					b.WriteByte('-')
				}
				prevSep = true
				continue
			}
			prevSep = false
			b.WriteRune(r)
		}
		return b.String()
	}
	return name
}
