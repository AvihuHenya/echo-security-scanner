# Decisions

The design decisions behind the service, with the reason and the trade-off for each. Measurements
are from the development machine and were taken on 2026-12-01.

## Data

**Latest scan only, no history.** A successful scan replaces that image's findings in one
transaction. A failed scan keeps the last good findings and records the error. *Trade-off:* findings
can be up to one cycle older than the newest attempt, and nothing records how they changed.

**Scan state is stored, with two timestamps.** `scan_status` is `pending`, `success` or `failed`.
`last_scanned_at` is the last attempt and `last_success_at` the last success, so a client can see how
old the findings are after later failures. There is no `running` state, so a crash cannot leave one
stuck.

**Severity is stored per finding.** Trivy rates a CVE differently depending on the data source of each
image's operating system (49 CVEs differ between images in the stored data). `GET /api/cves` derives
one level per CVE: the highest across images. *Trade-off:* a CVE rated `CRITICAL` in one image and
`MEDIUM` in another is not returned by `?severity=MEDIUM` in the global list.

**Package data is inline on `image_cves`, with no `packages` table.** No endpoint queries packages on
their own, and the replace leaves no orphaned rows. *Trade-off:* a standalone package query would
need a migration.

**CVE text is overwritten only by a non-empty value**, so a report without a title never erases one.
*Trade-off:* the stored text can depend on scan order.

## Scanner

**Trivy CLI inside the app image, pinned to 0.76.2.** Server mode would still need the CLI as a
client, and 10 images do not justify a third service. The Docker socket is not mounted. Trivy pulls
from the registry directly, and the cache is a named volume.

**Sequential scans.** Trivy's default file-based scan cache is not designed for parallel scans (not
tested here), and sequential scans reuse analysed layers: a repeat scan took 1.5 to 4 seconds per
image. An in-memory cache would avoid the lock but drop that reuse. *Trade-off:* one slow scan delays
the rest. Scaling out would use `trivy server` or a shared cache backend.

**Timeouts and failures.** An image scan is stopped after 5 minutes (`SCAN_TIMEOUT_SECONDS`). Any
failure (image not found, registry error, timeout, invalid report, database write) marks that image
`failed` and moves on. There is no immediate retry, because the next cycle is the retry.

**The vulnerability database is updated once per cycle**, with its own 10 minute limit, and scans
then skip the update. If the update fails, the existing database is used. If there is none, every
image is marked `failed` with that reason.

**Fixed-rate scheduler that skips overlapping cycles.** A cycle starts at launch and every 15
minutes. If one is still running when the next is due, that tick is skipped. This is a timer and an
in-memory flag, so it assumes one app instance.

**Shutdown aborts an in-flight scan and records nothing.** An interrupted scan is not a failed one.
A database write already in progress finishes first, and Postgres rolls back anything cut short.

**The parser is strict about structure and lenient about severity.** A report must have
`SchemaVersion: 2` and an `ArtifactName`. One malformed finding rejects the whole report, so a CVE
cannot go missing silently. A missing or unknown severity becomes `UNKNOWN`. A valid report with no
vulnerabilities means zero findings, which is why `{}` is rejected: an accepted empty result would
delete an image's findings.

**`usr/share/java/libintl.jar` is skipped.** Trivy downloads a 1.5 GB Java database the first time it
sees any jar. The only jar in the 10 images is that one file (from Debian's `gettext-base`), and
Trivy identifies nothing in it. Skipping it cut the first `nginx:1.19` scan from 267 s to about 20 s
with identical findings. *Trade-off:* a different jar appearing later is still scanned, which would
bring the download back. Trivy's version check and telemetry are also disabled.

## API

**Distinct CVEs, counted at their highest severity.** A CVE that affects several packages in one
image counts once. Counting findings would overstate every total (3,568 findings against 2,140 CVEs
per image).

**All five severities are accepted** by `?severity=`, case-insensitively, one value only. Anything
else is a `400`.

**Lists carry titles, and only the single-CVE endpoint carries the description.** All descriptions
together are about 495 KB, against about 77 KB of titles.

**One entry per CVE with a `packages` list**, `snake_case` fields, and a named list in an object so
fields can be added later.

**Errors:** `404` for an image that is not scanned, a CVE with no current findings, or an unknown
route. `200` with an empty list for a configured image that is still `pending`. IDs are
case-sensitive. Every error body is `{ "error": "..." }`.

**Fixed ordering and no pagination.** CVEs worst first, then by ID. The responses measured at most
175 KB, and the spec allows things that do not scale.

## Tooling

**Hand-written migration runner**, run at startup: a `schema_migrations` table, a database lock, and
one transaction per file. *Trade-off:* no rollbacks.

**Everything runs in Docker Compose**, so a reviewer needs only Docker. A `test` service runs the
tests the same way.

**Vitest, with unit and integration tests.** Parser, runner and scheduler are unit-tested. The
schema, the transactional replace, and the API rules are tested against a real PostgreSQL. No test
runs real Trivy.

**Arrow functions** for named functions.

## Findings that changed a decision

- The first scan of `nginx:1.19` took 267 s because of the Java database download. A debug run showed
  the single jar behind it, and skipping that file replaced the first idea of downloading the Java
  database up front.
- Checking the API against direct SQL confirmed that counting distinct CVEs, not findings, is the
  right unit for the summary.
