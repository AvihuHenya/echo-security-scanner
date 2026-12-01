# Database schema

PostgreSQL. The schema is created at startup by `src/db/migrations/001_init.sql`, applied by a small
migration runner (`src/db/migrate.ts`) that records each file in `schema_migrations` and applies it
once.

```mermaid
erDiagram
    images ||--o{ image_cves : "has findings"
    cves ||--o{ image_cves : "appears in"

    images {
        int id PK
        text name
        text tag
        text scan_status "pending, success or failed"
        timestamptz last_scanned_at
        timestamptz last_success_at
        text last_error
    }
    cves {
        text id PK "CVE-, GHSA-, DLA-, ..."
        text title
        text description
    }
    image_cves {
        int image_id PK, FK
        text cve_id PK, FK
        text package_name PK
        text installed_version PK
        text package_type PK
        text fixed_version
        text severity "CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN"
    }
```

`images` has a unique constraint on `(name, tag)`. `image_cves` has an index on `cve_id`, which
serves `GET /api/cves/:cve_id/images`. Its primary key starts with `image_id`, which serves the
per-image lookups.

## Tables

**`images`**: the 10 configured images, inserted at startup. `scan_status` starts as `pending`.
`last_scanned_at` is the last attempt. `last_success_at` is the last attempt that succeeded, so it
shows how old the stored findings are after later failures. `last_error` holds the failure message
(cut to 2,000 characters) and is cleared by the next success.

**`cves`**: one row per vulnerability ID, shared by all images. The ID is whatever Trivy reports
(`CVE-`, `GHSA-`, `DLA-`, `DSA-`, `GO-`, `TEMP-`). `title` and `description` are nullable because
Trivy does not always provide them.

**`image_cves`**: one row per finding, meaning one CVE in one package of one image. The package
information is stored here, next to the severity and fixed version.

## Design choices

**Only the latest scan is kept (no history).** A successful scan replaces that image's findings in
one transaction. A failed scan records the error and leaves the last good findings in place. The
cost is that there is no record of how findings changed over time.

**Severity belongs to the finding, not to the CVE.** Trivy takes the severity from the data source
for each operating system, so the same CVE can be rated differently in different images. In the
stored data 49 CVEs are. Keeping severity per finding records what Trivy reported for each image,
and a replace never leaves a stale rating behind. `GET /api/cves` derives one level per CVE at query
time: the highest across images. The consequence is that a CVE rated `CRITICAL` in one image and
`MEDIUM` in another is not returned by `?severity=MEDIUM` there.

**Packages are columns on `image_cves`, not a table.** No endpoint queries packages on their own,
the replace leaves no orphaned package rows, and writes need no extra lookup. If standalone package
or SBOM queries were ever needed, extracting a `packages` table is a straightforward migration.

**CVE text is shared.** `title` and `description` are overwritten by a newer non-empty value and
never erased by an empty one. The stored text can therefore depend on scan order. No filter depends
on it.

**Counts are distinct CVEs.** One CVE often affects several packages in the same image, so counting
findings would overstate every total (3,568 findings against 2,140 CVEs per image in the data
captured for the examples).

**Unused CVE rows are left in place.** A `cves` row that no finding refers to is not deleted, so
every query reaches CVEs through `image_cves`.
