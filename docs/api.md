# API

Base URL: `http://localhost:3000`. All responses are JSON.

The examples below are **real responses captured on 2026-12-01** (Trivy 0.76.2), trimmed where
noted. CVE data changes over time, so your numbers will differ.

## Conventions

- Field names are `snake_case`. Timestamps are ISO 8601 strings in UTC.
- **Severities** are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `UNKNOWN` (Trivy reports
  `UNKNOWN` when it has no rating). Listed from worst to least severe.
- A CVE counts **once per image, at its highest severity in that image**, even when it affects
  several packages. A package entry still carries its own severity.
- In `GET /api/cves` a CVE's severity is the **highest across all images**. The same CVE can be
  rated differently by different images' sources, so check the per-image endpoints for each image's
  own rating.
- `?severity=` is case-insensitive (`high` works) and takes one value.
- IDs, image names and tags are **case-sensitive**. IDs are not always `CVE-`: results also contain
  `GHSA-`, `DLA-`, `DSA-`, `GO-` and `TEMP-` IDs.
- Lists are **not paginated**. Order is fixed: CVEs worst severity first, then by ID; images in the
  order of the configured list; packages by name, then version.
- Every error is `{ "error": "<message>" }`.

## Freshness

An image keeps its last good findings when a later scan fails. Every response that shows an image
includes `scan_status` (`pending`, `success` or `failed`) and `last_success_at`, so you can
tell how old the findings are. `last_error` explains a failure.

## `GET /health`

```bash
curl http://localhost:3000/health
```

`200` when the database answers, otherwise `503` with `{ "status": "error" }`.

```json
{
  "status": "ok"
}
```

## `GET /api/images`

Every scanned image with its scan state and a count of distinct CVEs per severity.

```bash
curl http://localhost:3000/api/images
```

```json
{
  "images": [
    {
      "name": "nginx",
      "tag": "1.19",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:52:59.577Z",
      "last_success_at": "2026-12-01T19:52:59.577Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 34,
        "HIGH": 92,
        "MEDIUM": 119,
        "LOW": 24,
        "UNKNOWN": 9,
        "total": 278
      }
    },
    {
      "name": "postgres",
      "tag": "12",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:53:27.709Z",
      "last_success_at": "2026-12-01T19:53:27.709Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 14,
        "HIGH": 134,
        "MEDIUM": 192,
        "LOW": 109,
        "UNKNOWN": 24,
        "total": 473
      }
    },
    {
      "name": "redis",
      "tag": "6.0",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:53:36.164Z",
      "last_success_at": "2026-12-01T19:53:36.164Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 11,
        "HIGH": 97,
        "MEDIUM": 168,
        "LOW": 90,
        "UNKNOWN": 16,
        "total": 382
      }
    },
    {
      "name": "node",
      "tag": "14-alpine",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:53:45.490Z",
      "last_success_at": "2026-12-01T19:53:45.490Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 3,
        "HIGH": 28,
        "MEDIUM": 28,
        "LOW": 15,
        "UNKNOWN": 0,
        "total": 74
      }
    },
    {
      "name": "python",
      "tag": "3.8-slim",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:53:55.771Z",
      "last_success_at": "2026-12-01T19:53:55.771Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 8,
        "HIGH": 78,
        "MEDIUM": 154,
        "LOW": 94,
        "UNKNOWN": 19,
        "total": 353
      }
    },
    {
      "name": "alpine",
      "tag": "3.12",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:53:58.490Z",
      "last_success_at": "2026-12-01T19:53:58.490Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 1,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
        "total": 1
      }
    },
    {
      "name": "ubuntu",
      "tag": "20.04",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:54:05.084Z",
      "last_success_at": "2026-12-01T19:54:05.084Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 1,
        "LOW": 0,
        "UNKNOWN": 0,
        "total": 1
      }
    },
    {
      "name": "mysql",
      "tag": "8.0",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:54:52.742Z",
      "last_success_at": "2026-12-01T19:54:52.742Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 2,
        "HIGH": 127,
        "MEDIUM": 139,
        "LOW": 10,
        "UNKNOWN": 1,
        "total": 279
      }
    },
    {
      "name": "mongo",
      "tag": "4.4",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:55:17.467Z",
      "last_success_at": "2026-12-01T19:55:17.467Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 1,
        "HIGH": 44,
        "MEDIUM": 55,
        "LOW": 4,
        "UNKNOWN": 2,
        "total": 106
      }
    },
    {
      "name": "httpd",
      "tag": "2.4",
      "scan_status": "success",
      "last_scanned_at": "2026-12-01T19:55:27.399Z",
      "last_success_at": "2026-12-01T19:55:27.399Z",
      "last_error": null,
      "cve_counts": {
        "CRITICAL": 1,
        "HIGH": 26,
        "MEDIUM": 62,
        "LOW": 86,
        "UNKNOWN": 18,
        "total": 193
      }
    }
  ]
}
```

Before an image's first scan, `scan_status` is `pending`, the timestamps are `null` and every
count is `0`.

## `GET /api/images/:image_name/:tag/cves`

The CVEs found in one image, with the affected packages. Optional `?severity=` keeps the CVEs whose
highest severity in this image is that value.

```bash
curl http://localhost:3000/api/images/alpine/3.12/cves
```

```json
{
  "image": {
    "name": "alpine",
    "tag": "3.12",
    "scan_status": "success",
    "last_scanned_at": "2026-12-01T19:53:58.490Z",
    "last_success_at": "2026-12-01T19:53:58.490Z",
    "last_error": null
  },
  "cves": [
    {
      "id": "CVE-2022-37434",
      "title": "zlib: heap-based buffer over-read and overflow in inflate() in inflate.c via a large gzip header extra field",
      "severity": "CRITICAL",
      "packages": [
        {
          "name": "zlib",
          "version": "1.2.12-r0",
          "type": "alpine",
          "fixed_version": "1.2.12-r2",
          "severity": "CRITICAL"
        }
      ]
    }
  ]
}
```

With a filter (trimmed to the first 2 of 34 CVEs):

```bash
curl "http://localhost:3000/api/images/nginx/1.19/cves?severity=critical"
```

```json
{
  "image": {
    "name": "nginx",
    "tag": "1.19",
    "scan_status": "success",
    "last_scanned_at": "2026-12-01T19:52:59.577Z",
    "last_success_at": "2026-12-01T19:52:59.577Z",
    "last_error": null
  },
  "cves": [
    {
      "id": "CVE-2018-25009",
      "title": "libwebp: out-of-bounds read in WebPMuxCreateInternal",
      "severity": "CRITICAL",
      "packages": [
        {
          "name": "libwebp6",
          "version": "0.6.1-2",
          "type": "debian",
          "fixed_version": "0.6.1-2+deb10u1",
          "severity": "CRITICAL"
        }
      ]
    },
    {
      "id": "CVE-2018-25010",
      "title": "libwebp: out-of-bounds read in ApplyFilter()",
      "severity": "CRITICAL",
      "packages": [
        {
          "name": "libwebp6",
          "version": "0.6.1-2",
          "type": "debian",
          "fixed_version": "0.6.1-2+deb10u1",
          "severity": "CRITICAL"
        }
      ]
    }
  ]
}
```

An image that is configured but not scanned yet returns `200` with an empty `cves` list.

## `GET /api/cves`

Every unique CVE across all images, worst first. Optional `?severity=` keeps the CVEs whose highest
severity across images is that value. Descriptions are left out of lists. Use the endpoint below for
one CVE's description.

```bash
curl "http://localhost:3000/api/cves?severity=CRITICAL"
```

Trimmed to the first 3 of 51 CVEs.

```json
{
  "cves": [
    {
      "id": "CVE-2018-25009",
      "title": "libwebp: out-of-bounds read in WebPMuxCreateInternal",
      "severity": "CRITICAL"
    },
    {
      "id": "CVE-2018-25010",
      "title": "libwebp: out-of-bounds read in ApplyFilter()",
      "severity": "CRITICAL"
    },
    {
      "id": "CVE-2018-25011",
      "title": "libwebp: heap-based buffer overflow in PutLE16()",
      "severity": "CRITICAL"
    }
  ]
}
```

## `GET /api/cves/:cve_id/images`

The images affected by one CVE, with package details and each image's freshness.

```bash
curl http://localhost:3000/api/cves/CVE-2022-37434/images
```

```json
{
  "cve": {
    "id": "CVE-2022-37434",
    "title": "zlib: heap-based buffer over-read and overflow in inflate() in inflate.c via a large gzip header extra field",
    "description": "zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow in inflate in inflate.c via a large gzip header extra field. NOTE: only applications that call inflateGetHeader are affected. Some common applications bundle the affected zlib source code but may be unable to call inflateGetHeader (e.g., see the nodejs/node reference)."
  },
  "images": [
    {
      "name": "alpine",
      "tag": "3.12",
      "severity": "CRITICAL",
      "scan_status": "success",
      "last_success_at": "2026-12-01T19:53:58.490Z",
      "packages": [
        {
          "name": "zlib",
          "version": "1.2.12-r0",
          "type": "alpine",
          "fixed_version": "1.2.12-r2",
          "severity": "CRITICAL"
        }
      ]
    },
    {
      "name": "nginx",
      "tag": "1.19",
      "severity": "CRITICAL",
      "scan_status": "success",
      "last_success_at": "2026-12-01T19:52:59.577Z",
      "packages": [
        {
          "name": "zlib1g",
          "version": "1:1.2.11.dfsg-1",
          "type": "debian",
          "fixed_version": "1:1.2.11.dfsg-1+deb10u2",
          "severity": "CRITICAL"
        }
      ]
    }
  ]
}
```

## Errors

| Situation | Status |
|---|---|
| Unknown, empty or repeated `severity` | `400` |
| A parameter with a NUL byte or a bad URL encoding | `400` |
| Image not in the scanned list | `404` |
| A CVE that no image currently has a finding for | `404` |
| Unknown route or method | `404` |
| Unexpected failure | `500` |

```bash
curl "http://localhost:3000/api/cves?severity=urgent"
```

`400`:

```json
{
  "error": "Unknown severity \"URGENT\". Allowed: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL"
}
```

```bash
curl http://localhost:3000/api/images/nginx/9.9/cves
```

`404`:

```json
{
  "error": "Image \"nginx:9.9\" not found"
}
```
