"""Load Trivy JSON reports into PostgreSQL.

Usage: python -m triage.parse_load baseline|rescan

Reports can be 80+ MB, so they are streamed: one finding in memory at a time.
"""
import argparse
import gzip
import resource
from collections import Counter
from decimal import Decimal
from pathlib import Path

import ijson

from triage.db import ROOT, connect, init_schema

# Fallback when NVD has no CVSS v3 score: the low end of each severity band.
SEVERITY_SCORES = {
    "CRITICAL": Decimal("9.0"),
    "HIGH": Decimal("7.0"),
    "MEDIUM": Decimal("4.0"),
    "LOW": Decimal("0.1"),
    "UNKNOWN": None,
}


def score_finding(vuln):
    """Return (cvss_score, score_source) for one Trivy vulnerability."""
    nvd_score = ((vuln.get("CVSS") or {}).get("nvd") or {}).get("V3Score")
    if nvd_score is not None:  # a real 0.0 is still a score
        return nvd_score, "nvd"
    derived = SEVERITY_SCORES[vuln["Severity"]]
    return derived, "none" if derived is None else "derived"


def read_header(path):
    """Return (image_ref, scanned_at) without reading the findings."""
    header = {}
    with gzip.open(path, "rb") as f:
        for prefix, _, value in ijson.parse(f):
            if prefix in ("ArtifactName", "CreatedAt"):
                header[prefix] = value
                if len(header) == 2:
                    return header["ArtifactName"], header["CreatedAt"]
    raise ValueError(f"{path}: missing ArtifactName or CreatedAt")


def load_report(conn, path, scan_type):
    """Load (or reload) one scan in a single transaction; return source counts."""
    image_name = path.name.removesuffix(".json.gz")
    image_ref, scanned_at = read_header(path)
    sources = Counter()

    with conn.transaction(), conn.cursor() as cur:
        cur.execute(
            "DELETE FROM scans WHERE image_name = %s AND scan_type = %s AND scanned_at = %s",
            (image_name, scan_type, scanned_at),
        )
        scan_id = cur.execute(
            "INSERT INTO scans (image_name, image_ref, scanned_at, scan_type)"
            " VALUES (%s, %s, %s, %s) RETURNING scan_id",
            (image_name, image_ref, scanned_at, scan_type),
        ).fetchone()[0]

        with gzip.open(path, "rb") as f, cur.copy(
            "COPY findings (scan_id, cve_id, package_name, installed_version,"
            " fixed_version, severity, cvss_score, score_source, title) FROM STDIN"
        ) as copy:
            for v in ijson.items(f, "Results.item.Vulnerabilities.item"):
                score, source = score_finding(v)
                copy.write_row((
                    scan_id, v["VulnerabilityID"], v["PkgName"], v["InstalledVersion"],
                    v.get("FixedVersion") or None, v["Severity"], score, source,
                    v.get("Title") or None,
                ))
                sources[source] += 1
    return image_ref, sources


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("scan_type", choices=["baseline", "rescan"])
    parser.add_argument("--scans-dir", type=Path, default=ROOT / "scans")
    args = parser.parse_args()

    # Later rescans live in subfolders, e.g. scans/rescan/iteration-2/.
    reports = sorted((args.scans_dir / args.scan_type).rglob("*.json.gz"))
    if not reports:
        parser.error(f"no .json.gz reports in {args.scans_dir / args.scan_type}")

    with connect() as conn:
        init_schema(conn)
        for path in reports:
            image_ref, sources = load_report(conn, path, args.scan_type)
            print(f"{path.name} ({image_ref}): {sources.total()} findings, scores: "
                  f"nvd={sources['nvd']} derived={sources['derived']} none={sources['none']}")

    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(f"Peak memory: {peak_mb:.0f} MB")


if __name__ == "__main__":
    main()
