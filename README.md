# Container Security Scanner

A backend service that scans 10 Docker images for vulnerabilities with [Trivy](https://trivy.dev),
stores the findings in PostgreSQL, and serves them over a small REST API.

- Scans `nginx:1.19`, `postgres:12`, `redis:6.0`, `node:14-alpine`, `python:3.8-slim`,
  `alpine:3.12`, `ubuntu:20.04`, `mysql:8.0`, `mongo:4.4` and `httpd:2.4`, at startup and then every
  15 minutes.
- Keeps the latest result for each image. A failed scan records its error and leaves the last good
  findings in place.
- Node.js 22, TypeScript, Express 5, PostgreSQL, Zod, Docker Compose.

## Prerequisites

- Docker with Compose v2.
- Free ports **3000** (API) and **5432** (PostgreSQL), both bound to `localhost` only.
- About 3 GB of free disk: Trivy's database and cache take about 1.9 GB, and the Docker images and
  PostgreSQL data the rest.
- Internet access to Docker Hub and Trivy's database mirror. Nothing else needs to be installed:
  Node and Trivy run inside the containers.

## Run it

```bash
docker compose up --build
```

On the first start the app downloads Trivy's vulnerability database (about 1.8 GB) and then scans the
images one at a time. On an empty setup the first cycle took about 3.5 minutes here, including that
download, and it will take longer on a slower connection. Later cycles took about 25 seconds.

The API is available straight away. An image's `scan_status` is `pending` until its first scan
finishes, so lists fill in as scans complete.

```bash
curl http://localhost:3000/health
curl http://localhost:3000/api/images
curl "http://localhost:3000/api/cves?severity=CRITICAL"
curl http://localhost:3000/api/images/nginx/1.19/cves
curl http://localhost:3000/api/cves/CVE-2022-37434/images
```

Progress is in the logs (`docker compose logs -f app`): a line when each cycle starts, and a line per
image with its duration and number of findings. Stop with `docker compose down`. Add `-v` to also
delete the database and Trivy's cache.

See [docs/api.md](docs/api.md) for every endpoint with example responses.

## Configuration

Set these in the shell (or an `.env` file) before `docker compose up`.

| Variable | Default | Meaning |
|---|---|---|
| `SCAN_INTERVAL_SECONDS` | `900` | Time between scan cycles (15 minutes) |
| `SCAN_TIMEOUT_SECONDS` | `300` | An image scan that runs longer is stopped and marked `failed` |

The app also reads `DATABASE_URL` and `PORT`. Compose sets both.

## Tests

```bash
docker compose run --rm test
```

This runs the typecheck and all tests against the Compose PostgreSQL (a separate `scanner_test`
database), and needs only Docker. To run them on your machine instead, use Node 22.12 or later:

```bash
docker compose up -d postgres
npm ci
npm test              # everything
npm run test:unit     # no database needed
```

No test runs the real Trivy or pulls an image. The scanner is tested with a stand-in command, and the
parser with saved reports in `test/fixtures/`.

## How it works

```
 every 15 min          per image, one at a time
┌───────────┐   ┌──────────────────────────────────────────────┐   ┌────────────┐
│ scheduler │──▶│ trivy image → parse and validate → one       │──▶│ PostgreSQL │◀── REST API
└───────────┘   │ transaction that replaces the image's rows   │   └────────────┘
                └──────────────────────────────────────────────┘
```

| Path | Role |
|---|---|
| `src/scanner/` | Scheduler, one scan cycle, the Trivy runner, and a pure parser for Trivy's JSON |
| `src/db/` | Connection pool, migrations, the transactional writes, and the API's read queries |
| `src/api/` | Express routes, input validation and error handling. No SQL and no Trivy. |
| `src/index.ts` | Wiring and graceful shutdown |

Scans run **one at a time** on purpose. Trivy's default scan cache is a file that is not designed
for parallel scans (this was not tested here), and sequential scans reuse already-analysed layers:
a repeat scan took 1.5 to 4 seconds per image in our measurements.

More detail: [docs/schema.md](docs/schema.md) (tables and diagram) and
[docs/decisions.md](docs/decisions.md) (the decisions and their trade-offs).

## Known limits

- **No pagination.** Every list returns everything. The largest response in the example data is
  about 175 KB.
- **Latest scan only.** There is no history of how findings changed.
- **One app instance.** The guard against overlapping cycles lives in memory.
- **IDs and image names are case-sensitive.** Image names must be a single path segment, which holds
  for all 10 images.
- **The images are end-of-life**, so results depend on what Trivy's data covers for old releases.
  Trivy reports `alpine:3.12` as end-of-life and warns that detection "may be insufficient" for
  Debian 10 (seen on `nginx:1.19`). `alpine:3.12` shows 1 finding while `postgres:12` shows
  hundreds.
- **Severity can differ between images** for the same CVE. The per-image endpoints show each image's
  own rating, and `GET /api/cves` shows the highest.
- **Docker Hub limits anonymous pulls.** Each cycle contacts Docker Hub for every image. No limit
  was hit during development, but a limited or slow connection can make scans fail. They are retried
  at the next cycle.
- Trivy is pinned to 0.76.2. The database and images are as of the day they are downloaded.

## Documentation

- [docs/api.md](docs/api.md): endpoints, parameters, errors, example responses
- [docs/schema.md](docs/schema.md): database schema and design choices
- [docs/decisions.md](docs/decisions.md): decision log
- [docs/ai-usage.md](docs/ai-usage.md): how AI tools were used
