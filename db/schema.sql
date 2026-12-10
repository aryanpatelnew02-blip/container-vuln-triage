-- Safe to run repeatedly.

CREATE TABLE IF NOT EXISTS scans (
    scan_id    INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    image_name TEXT NOT NULL,          -- stable name: 'sample-app', 'python-3.8'
    image_ref  TEXT NOT NULL,          -- exact image scanned, e.g. 'python:3.8'
    scanned_at TIMESTAMPTZ NOT NULL,   -- when Trivy ran, not when we loaded it
    scan_type  TEXT NOT NULL CHECK (scan_type IN ('baseline', 'rescan'))
);
-- An image can be rescanned several times, so every scan is kept.
ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_image_name_scan_type_key;
CREATE UNIQUE INDEX IF NOT EXISTS scans_unique_idx
    ON scans (image_name, scan_type, scanned_at);

CREATE TABLE IF NOT EXISTS findings (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scan_id           INTEGER NOT NULL REFERENCES scans ON DELETE CASCADE,
    cve_id            TEXT NOT NULL,   -- usually a CVE, but may be GHSA etc.
    package_name      TEXT NOT NULL,
    installed_version TEXT NOT NULL,
    fixed_version     TEXT,            -- NULL = no fix available
    severity          TEXT NOT NULL
        CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')),
    cvss_score        NUMERIC(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
    -- nvd = real NVD v3 score, derived = mapped from severity, none = no score
    score_source      TEXT NOT NULL CHECK (score_source IN ('nvd', 'derived', 'none')),
    title             TEXT,
    CHECK ((score_source = 'none') = (cvss_score IS NULL))
);
CREATE INDEX IF NOT EXISTS findings_scan_id_idx ON findings (scan_id);

-- The newest scan of each type per image. Reports and the dashboard use only these.
CREATE OR REPLACE VIEW latest_scans AS
SELECT DISTINCT ON (image_name, scan_type) *
FROM scans
ORDER BY image_name, scan_type, scanned_at DESC;

-- The single definition of "what to fix first": severity, then fixable, then score.
-- NULLS LAST because Postgres sorts NULLs first in DESC order.
-- cve_id, package_name, id only break ties so the order is repeatable.
CREATE OR REPLACE VIEW prioritized_findings AS
SELECT s.image_name,
       s.scan_type,
       f.*,
       (f.fixed_version IS NOT NULL) AS fixable,
       ROW_NUMBER() OVER (
           PARTITION BY f.scan_id
           ORDER BY array_position(
                        ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'], f.severity),
                    (f.fixed_version IS NOT NULL) DESC,
                    f.cvss_score DESC NULLS LAST,
                    f.cve_id, f.package_name, f.id
       ) AS priority_rank
FROM findings f
JOIN latest_scans s USING (scan_id);
