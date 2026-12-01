CREATE TABLE images (
  id              integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name            text NOT NULL,
  tag             text NOT NULL,
  scan_status     text NOT NULL DEFAULT 'pending'
                  CHECK (scan_status IN ('pending', 'success', 'failed')),
  last_scanned_at timestamptz,
  last_success_at timestamptz,
  last_error      text,
  UNIQUE (name, tag)
);

CREATE TABLE cves (
  id          text PRIMARY KEY,
  title       text,
  description text
);

CREATE TABLE image_cves (
  image_id          integer NOT NULL REFERENCES images (id),
  cve_id            text    NOT NULL REFERENCES cves (id),
  package_name      text    NOT NULL,
  installed_version text    NOT NULL,
  package_type      text    NOT NULL,
  fixed_version     text,
  severity          text    NOT NULL
                    CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
  PRIMARY KEY (image_id, cve_id, package_name, installed_version, package_type)
);

CREATE INDEX image_cves_cve_id_idx ON image_cves (cve_id);
