-- Run with:
--   docker compose exec -T db sh -c 'psql -U $POSTGRES_USER -d $POSTGRES_DB' < sql/reports.sql

\echo '=== Report 1: Findings by severity ==='
SELECT image_name, scan_type, severity,
       count(*)               AS findings,
       count(DISTINCT cve_id) AS distinct_ids
FROM prioritized_findings
GROUP BY image_name, scan_type, severity
ORDER BY image_name, scan_type,
         array_position(ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'], severity);

\echo '=== Report 2: Fixable vs unfixable ==='
SELECT image_name, scan_type,
       count(*) FILTER (WHERE fixable)                              AS fixable,
       count(*) FILTER (WHERE NOT fixable)                          AS unfixable,
       round(100.0 * count(*) FILTER (WHERE fixable) / count(*), 1) AS pct_fixable
FROM prioritized_findings
GROUP BY image_name, scan_type
ORDER BY image_name, scan_type;

\echo '=== Report 3: Top 10 most vulnerable packages per image ==='
WITH packages AS (
    SELECT image_name, scan_type, package_name,
           count(*)                                                AS findings,
           count(*) FILTER (WHERE severity IN ('CRITICAL', 'HIGH')) AS critical_high,
           ROW_NUMBER() OVER (
               PARTITION BY image_name, scan_type
               ORDER BY count(*) DESC, package_name
           ) AS rank
    FROM prioritized_findings
    GROUP BY image_name, scan_type, package_name
)
SELECT image_name, scan_type, rank, package_name, findings, critical_high
FROM packages
WHERE rank <= 10
ORDER BY image_name, scan_type, rank;

\echo '=== Report 4: Prioritized findings (top 20 per image) ==='
SELECT image_name, scan_type, priority_rank, cve_id, package_name,
       installed_version, fixed_version, severity, cvss_score, score_source
FROM prioritized_findings
WHERE priority_rank <= 20
ORDER BY image_name, scan_type, priority_rank;
