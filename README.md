# Holdback

Holdback is a self-hosted package firewall for npm and PyPI. Point `npm`,
`pnpm`, `yarn` or `pip` at it instead of the public registry and it serves the
same packages, minus the versions your policy does not trust yet:

- versions published less than a set number of hours ago (72 by default)
- versions with a malicious-package advisory (`MAL-`) on [OSV](https://osv.dev)
- npm versions that add an install script the previous version did not have

It runs as a single Go binary with a built-in dashboard and a SQLite audit log.

Demo: https://holdback.onrender.com (free instance, the first request after a
quiet period can take up to a minute)

![Overview page](docs/images/overview.png)

## Why

A common way to attack npm and PyPI users is to publish a bad version of a
popular package, often with a `postinstall` script, and wait for builds to pull
it in. These versions tend to be reported and removed after a short time, but
anything that installed them before that has already run the code.

Holding new versions back for a few days, and refusing versions already marked
as malicious, closes most of that window. Doing it in a proxy means every
developer machine, CI job and Docker build gets the same rules without any
client setup.

## Features

- **npm proxy** at `/npm/`. Held-back versions are removed from the package
  metadata, `latest` moves to the newest allowed version, and a direct request
  for a held-back tarball gets `403`.
- **PyPI proxy** at `/pypi/simple/`. Supports the HTML (PEP 503) and JSON
  (PEP 691) index formats and PEP 658 metadata files. File downloads are
  checked as well.
- **Exemptions** for one version or a whole package, for when you need a fix
  that is still inside the cooldown. Versions with a malicious advisory cannot
  be exempted.
- **Audit log and dashboard** showing what was held back and why, with policy
  and exemptions editable from the browser.

<table>
  <tr>
    <td><img src="docs/images/decisions.png" alt="Decisions page"></td>
    <td><img src="docs/images/policy.png" alt="Policy page"></td>
  </tr>
</table>

## Quick start

```sh
export HOLDBACK_ADMIN_TOKEN=$(openssl rand -hex 24)
docker compose up -d
```

Or from source (Go 1.26, Node 22):

```sh
make web build
HOLDBACK_ADMIN_TOKEN=$(openssl rand -hex 24) ./bin/holdback
```

Open http://localhost:8080 and sign in with the admin token.

Then point your clients at it:

```sh
npm config set registry http://localhost:8080/npm/
pip install --index-url http://localhost:8080/pypi/simple/ requests
```

In CI, set `npm_config_registry` or `PIP_INDEX_URL` to the same URLs.

When a version is held back, npm reports `No matching version found` and pip
reports `Could not find a version that satisfies the requirement`. The
Decisions page shows the reason.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `HOLDBACK_ADDR` | `:8080` | Listen address |
| `HOLDBACK_DB` | `holdback.db` | SQLite file |
| `HOLDBACK_ADMIN_TOKEN` | empty | Token for the dashboard and admin API, at least 16 characters. Both are off when it is empty |
| `HOLDBACK_PUBLIC_URL` | from the request | External URL used in rewritten download links |
| `HOLDBACK_NPM_UPSTREAM` | `https://registry.npmjs.org` | npm registry |
| `HOLDBACK_PYPI_INDEX` | `https://pypi.org/simple` | PyPI index |
| `HOLDBACK_PYPI_FILES` | `https://files.pythonhosted.org` | PyPI file host |
| `HOLDBACK_OSV_URL` | `https://api.osv.dev` | OSV API |
| `HOLDBACK_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

The policy is stored in the database and changed from the dashboard or
`PUT /api/policy`. The admin API (`/api/stats`, `/api/decisions`,
`/api/policy`, `/api/exemptions`) needs `Authorization: Bearer <token>`.

The repository includes a `render.yaml` for deploying on Render. On Render's
free plan the disk is not kept between restarts, so the policy and log reset.

## Security notes

- The registry endpoints are read-only. Holdback streams files from upstream
  and does not store them.
- If OSV is unreachable, the malicious check is skipped for that request and a
  warning is logged. The cooldown still applies.
- The container is distroless, runs as non-root and works with a read-only
  root filesystem.

## Limitations

- npm and PyPI only.
- The install-script check reads the registry metadata, not the tarball, so it
  will not catch a payload added to a script that already existed.
- One instance writes to one SQLite file.

## Development

```sh
make test       # Go tests with the race detector
make test-web   # dashboard tests
make lint       # gofmt, go vet, TypeScript
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
