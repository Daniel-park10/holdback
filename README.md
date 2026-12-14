# Holdback

Holdback is a self-hosted package firewall for npm and PyPI. You point `npm`,
`pnpm`, `yarn` or `pip` at it instead of the public registry, and it serves the
same packages with the risky versions taken out: releases that are only a few
hours old, versions with a known malicious-package advisory, and npm versions
that suddenly add an install script.

It runs as one Go binary with the dashboard built in and a SQLite file for the
audit log. Nothing has to be installed on developer machines, and it does not
depend on any paid service.

![Overview page](docs/images/overview.png)

## Why

Most recent npm and PyPI attacks follow the same pattern. An attacker takes
over a maintainer account or publishes a lookalike, pushes a new version with
a `postinstall` script or an import-time payload, and waits for CI pipelines
and developer laptops to pull it. The bad version is usually reported and
pulled within hours to a few days, but by then it has already run on every
machine that installed it in that window.

Two simple checks help a lot here:

1. **Do not install a version the moment it is published.** A cooldown of a
   few days means the registry, security vendors and OSV get a chance to flag
   it first. pnpm (`minimumReleaseAge`) and npm (`min-release-age`) have added
   client-side settings for this, but they only help on machines where someone
   remembered to set them, and pip has nothing comparable.
2. **Refuse versions that are already known to be malicious.** The
   [OSV](https://osv.dev) database publishes `MAL-` advisories for malicious
   npm and PyPI packages, fed by the OpenSSF malicious-packages project.

Holdback applies both at the registry level, so every client, CI runner and
Docker build that uses it gets the same policy, and every decision ends up in
one audit log.

## How it compares

| | Client setting (pnpm, npm) | SCA scanners | Hosted firewalls | Holdback |
|---|---|---|---|---|
| Works for npm, pnpm, yarn and pip | per client | yes | yes | yes |
| Stops the install, not just reports it | yes | no, runs after | yes | yes |
| Release cooldown | yes | no | some | yes |
| Malicious advisories (OSV `MAL-`) | no | yes | yes | yes |
| New install script detection | no | some | yes | yes |
| Central policy and audit log | no | yes | yes | yes |
| Self-hosted, no data leaves your network except upstream fetches | yes | varies | no | yes |

SCA tools such as OpenSCA and MurphySec scan what is already in your lockfile.
Holdback works before that point and controls which versions can end up in the
lockfile. You can use both.

## Features

- **npm registry proxy** at `/npm/`. Package metadata is filtered: held-back
  versions and their `time` entries are removed, dist-tags that point at them
  are dropped, and `latest` is moved to the newest allowed stable version.
  Tarball URLs are rewritten to go through Holdback, and a held-back tarball
  is refused with `403` even if a client asks for it directly.
- **PyPI simple index proxy** at `/pypi/simple/`. Supports both the HTML API
  (PEP 503) and the JSON API (PEP 691), keeps hashes, `requires-python` and
  yanked markers, and serves PEP 658 metadata files. Downloads go through
  `/pypi/files/` and are checked again.
- **Policy rules**
  - cooldown in hours (default 72)
  - malicious versions from OSV `MAL-` advisories (on)
  - npm versions that add a `preinstall`, `install` or `postinstall` script, or
    a `binding.gyp`, when the previous release did not have one (on)
  - deprecated npm versions (off)
- **Exemptions** for one version or a whole package, for the day you need an
  urgent fix that is still inside the cooldown. A version with a malicious
  advisory can never be exempted.
- **Audit log** of every held-back version, every exemption used and every
  file served, with request counts.
- **Dashboard** for stats, decisions, policy and exemptions, served from the
  same binary.

<table>
  <tr>
    <td><img src="docs/images/decisions.png" alt="Decisions page"></td>
    <td><img src="docs/images/policy.png" alt="Policy page"></td>
  </tr>
</table>

## Quick start

With Docker:

```sh
export HOLDBACK_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up -d
```

Or build from source (Go 1.26 and Node 22):

```sh
make web build
HOLDBACK_ADMIN_TOKEN=$(openssl rand -hex 24) ./bin/holdback
```

Open http://localhost:8080 and sign in with the admin token.

### Deploying

The repository has a `render.yaml`, so it can be deployed on Render as a
Blueprint. Render builds the Dockerfile and generates `HOLDBACK_ADMIN_TOKEN`;
you can copy it from the service's Environment tab. On the free plan the disk
is not persistent, so the policy and audit log reset when the service restarts.
For real use, attach a disk at `/data` or run the container anywhere you can
mount a volume.

## Pointing clients at it

**npm, pnpm and yarn**

```sh
npm config set registry http://localhost:8080/npm/
# or per project, in .npmrc
registry=http://localhost:8080/npm/
```

For an existing lockfile, the `resolved` URLs still point at the public
registry. Delete the lockfile and install again, or run
`npm install --registry http://localhost:8080/npm/` once, to route everything
through Holdback.

**pip, uv and Poetry**

```sh
pip install --index-url http://localhost:8080/pypi/simple/ requests
# or in pip.conf
[global]
index-url = http://localhost:8080/pypi/simple/
```

**GitHub Actions**

```yaml
- run: npm ci
  env:
    npm_config_registry: https://holdback.internal.example.com/npm/
- run: pip install -r requirements.txt
  env:
    PIP_INDEX_URL: https://holdback.internal.example.com/pypi/simple/
```

When a client asks for a version that is held back, npm reports
`ETARGET No matching version found` and pip reports
`Could not find a version that satisfies the requirement`. The Decisions page
shows why.

## Configuration

All configuration is through environment variables.

| Variable | Default | Description |
|---|---|---|
| `HOLDBACK_ADDR` | `:8080` | Listen address |
| `HOLDBACK_DB` | `holdback.db` | SQLite file for policy, exemptions and the audit log |
| `HOLDBACK_ADMIN_TOKEN` | empty | Bearer token for the admin API and dashboard. At least 16 characters. The admin API is off when empty |
| `HOLDBACK_PUBLIC_URL` | derived from the request | External URL, used when rewriting tarball and file links. Set it when running behind a proxy |
| `HOLDBACK_NPM_UPSTREAM` | `https://registry.npmjs.org` | npm registry to proxy |
| `HOLDBACK_PYPI_INDEX` | `https://pypi.org/simple` | PyPI simple index to proxy |
| `HOLDBACK_PYPI_FILES` | `https://files.pythonhosted.org` | Host for PyPI distribution files |
| `HOLDBACK_OSV_URL` | `https://api.osv.dev` | OSV API |
| `HOLDBACK_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

The policy itself is stored in the database and changed from the dashboard or
`PUT /api/policy`, so it survives restarts and needs no redeploy.

## Admin API

Every endpoint needs `Authorization: Bearer <HOLDBACK_ADMIN_TOKEN>`.

| Method and path | Description |
|---|---|
| `GET /api/stats` | Counts for the last 24 hours, by reason, and the latest held-back versions |
| `GET /api/decisions` | Audit log. Query: `status=blocked\|allowed`, `ecosystem=npm\|PyPI`, `q`, `limit`, `offset` |
| `GET /api/policy` | Current policy |
| `PUT /api/policy` | Replace the policy |
| `GET /api/exemptions` | List exemptions |
| `POST /api/exemptions` | Add one: `{"ecosystem":"npm","package":"lodash","version":"4.17.22","note":"..."}`. Use `*` for every version |
| `DELETE /api/exemptions/{id}` | Remove one |

`GET /healthz` and `GET /readyz` need no token.

## Security model

- The registry endpoints are read-only. Publish, unpublish and login requests
  are refused with `405`.
- Holdback never stores package contents. Tarballs and wheels are streamed
  from upstream, so the upstream TLS and the hashes in the package metadata
  still protect integrity end to end.
- If OSV cannot be reached, the malicious check is skipped for that request
  and a warning is logged, but the cooldown still applies. A fresh malicious
  release is caught by the cooldown, not by OSV, and failing open keeps CI
  working when OSV is down. OSV results are cached for one hour.
- The admin token is compared in constant time. The dashboard sends a strict
  Content Security Policy with no inline scripts or styles, and keeps the
  token in session storage, not in a cookie.
- The container image is distroless, runs as a non-root user, and works with a
  read-only root filesystem.

## Limitations

- Only npm and PyPI for now. Go modules and Maven Central are the next
  candidates.
- The install-script rule looks at `package.json` metadata from the registry,
  not inside the tarball. A payload hidden in an existing script, or in code
  that runs on `require`, is not detected by that rule. The cooldown and OSV
  rules still apply.
- PyPI has no install-script concept at the index level, so that rule is npm
  only.
- The audit log records a version when it is held back, exempted or
  downloaded. A version that later leaves the cooldown keeps its last
  recorded decision until someone downloads it.
- One instance, one SQLite file. For several replicas, put a shared cache in
  front and run one Holdback per replica, or move the store to Postgres.

## Development

```sh
make test       # Go tests with the race detector
make test-web   # dashboard tests (Vitest)
make lint       # gofmt, go vet, TypeScript
cd web && npm run dev   # dashboard with hot reload, proxies /api to :8080
```

Layout:

```
cmd/holdback        entry point
internal/policy     rules and decisions
internal/gate       evaluates a package against policy, OSV and exemptions
internal/osv        OSV client with caching
internal/npm        npm registry proxy
internal/pypi       PyPI simple index proxy
internal/store      SQLite store
internal/server     HTTP routing, admin API, embedded dashboard
web                 React dashboard
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
