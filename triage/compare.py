"""Compare baseline and rescan findings to verify that patching worked.

Usage: python -m triage.compare [--output docs/results.md]
"""
import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple

from triage.db import ROOT, connect

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
KERNEL_HEADERS = "linux-libc-dev"


class Finding(NamedTuple):
    image: str
    cve_id: str
    package: str
    severity: str
    fixed_version: str | None

    @property
    def pair(self):
        return self.image, self.cve_id, self.package


def load_findings(conn):
    """Return {image: {"baseline": [Finding], "rescan": [Finding]}} for fully scanned images."""
    images = defaultdict(dict)
    for image, scan_type in conn.execute("SELECT image_name, scan_type FROM scans ORDER BY 1, 2"):
        images[image][scan_type] = []
    rows = conn.execute(
        "SELECT scan_type, image_name, cve_id, package_name, severity, fixed_version"
        " FROM prioritized_findings ORDER BY image_name, priority_rank")
    for scan_type, *rest in rows:
        images[rest[0]][scan_type].append(Finding(*rest))
    return {name: scans for name, scans in images.items() if len(scans) == 2}


def critical_high(findings):
    return [f for f in findings if f.severity in ("CRITICAL", "HIGH")]


def ids(findings):
    return {f.cve_id for f in findings}


def reduction(before, after):
    """Percent reduction, or None when there was nothing to reduce."""
    return 100 * (before - after) / before if before else None


def count_status(before, after):
    return {"Fixed": len(before - after), "Still open": len(before & after),
            "Newly introduced": len(after - before)}


def compare(baseline, rescan):
    """Compare two lists of findings, for one image or several images together.

    Status is counted per (CVE, package) and per CVE. The CVE level is the headline:
    a new Debian release renames packages (libssl1.1 -> libssl3t64), which would make
    one surviving CVE look both fixed and newly introduced at the package level.
    """
    before, after = critical_high(baseline), critical_high(rescan)

    def without_headers(findings):
        return sum(f.package != KERNEL_HEADERS for f in findings)

    known = ids(baseline)
    known_pairs = {f.pair for f in baseline}
    new = [(f, "existing CVE, new package" if f.cve_id in known else "new CVE")
           for f in after if f.pair not in known_pairs]
    return {
        "total": (len(baseline), len(rescan)),
        "ch": (len(before), len(after)),
        "ch_ids": (len(ids(before)), len(ids(after))),
        "ch_no_headers": (without_headers(before), without_headers(after)),
        "severity": (Counter(f.severity for f in baseline), Counter(f.severity for f in rescan)),
        "cve_status": count_status(known, ids(rescan)),
        "ch_cve_status": count_status(ids(before), ids(after)),
        "pair_status": count_status(known_pairs, {f.pair for f in rescan}),
        "new_critical_high": new,
        "fixable_left": sum(f.fixed_version is not None for f in after),
    }


def compare_all(conn):
    """Return {image: comparison}, plus "combined" treating all images as one fleet."""
    images = load_findings(conn)
    results = {name: compare(s["baseline"], s["rescan"]) for name, s in images.items()}
    if results:
        results["combined"] = compare(
            [f for s in images.values() for f in s["baseline"]],
            [f for s in images.values() for f in s["rescan"]])
    return results


def new_critical_high(results):
    """One row per image and CVE, each judged against that image's own baseline."""
    new = [item for name, r in results.items() if name != "combined"
           for item in r["new_critical_high"]]
    grouped = {}
    for f, kind in new:
        row = grouped.setdefault((f.image, f.cve_id), {
            "Image": f.image, "Severity": f.severity, "ID": f.cve_id, "Kind": kind,
            "Packages": [], "Fix available": "no"})
        row["Packages"].append(f.package)
        if f.fixed_version:
            row["Fix available"] = "yes"
    return [{**r, "Packages": ", ".join(sorted(r["Packages"]))} for r in grouped.values()]


def db_dates():
    """Return the vulnerability DB date used by each scan type (None if unknown)."""
    dates = {}
    for scan_type in ("baseline", "rescan"):
        path = ROOT / "scans" / scan_type / "metadata.json"
        dates[scan_type] = (json.loads(path.read_text())["trivy"]["VulnerabilityDB"]["UpdatedAt"]
                            if path.exists() else None)
    return dates


def db_warning(dates):
    if dates["baseline"] and dates["baseline"] == dates["rescan"]:
        return None
    return (f"Vulnerability DB dates differ (baseline {dates['baseline']}, rescan "
            f"{dates['rescan']}), so some changes may come from DB updates, not patching.")


def pct(before_after):
    value = reduction(*before_after)
    return "n/a" if value is None else f"{value:.1f}%"


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(
        f"{c:,}" if isinstance(c, int) else str(c) for c in line) + " |" for line in lines)


def report(results, refs, dates):
    """Build the Markdown report."""
    warning = db_warning(dates)

    def before_after(key):
        return [[name, *r[key], pct(r[key])] for name, r in results.items()]

    def status(key):
        return [[name, *r[key].values()] for name, r in results.items()]

    severity = [
        [name, sev, r["severity"][0][sev], r["severity"][1][sev],
         pct((r["severity"][0][sev], r["severity"][1][sev]))]
        for name, r in results.items() for sev in SEVERITIES]
    new = [[str(v) for v in row.values()]
           for row in new_critical_high(results)]
    fixable = ", ".join(f"{name}: {r['fixable_left']}" for name, r in results.items()
                        if name != "combined")
    reduction_header = ["Image", "Before", "After", "Reduction"]
    status_header = ["Image", "Fixed", "Still open", "Newly introduced"]

    return f"""# Patch and verify: results

Generated by `python -m triage.compare --output docs/results.md`.

{"**WARNING:** " + warning if warning else
 f"Both scans used the same vulnerability DB ({dates['baseline'][:10]}), so the "
 "differences below do not come from DB updates."}

## What changed

{table(["Image", "Before", "After"], [[n, *pair] for n, pair in refs.items()])}

- **sample-app was patched:** new base image and upgraded dependencies, same `main.py`.
  `scripts/smoke_test.sh` passes on both versions.
- **python-3.8 was replaced, not patched:** Python 3.8 is end-of-life, so the remediation is a
  **base-image replacement** with a supported tag. This changes the Python version and drops
  packages the full image includes, such as ImageMagick and kernel headers. An app that needs
  them must add them back and be tested on the new version.

## CRITICAL + HIGH reduction

By findings (one CVE in three packages counts three times):

{table(reduction_header, before_after("ch"))}

By unique vulnerability ID:

{table(reduction_header, before_after("ch_ids"))}

By findings, ignoring `{KERNEL_HEADERS}`. These are kernel headers; containers run the host's
kernel, so they inflate the headline number:

{table(reduction_header, before_after("ch_no_headers"))}

## Findings by severity

{table(["Image", "Severity", "Before", "After", "Reduction"], severity)}

## Vulnerability status

By unique ID, all severities. **Fixed** = gone from every package, **still open** = still in at
least one package, **newly introduced** = not in the baseline:

{table(status_header, status("cve_status"))}

By unique ID, CRITICAL + HIGH only:

{table(status_header, status("ch_cve_status"))}

By (ID, package) pair, all severities. Package renames between Debian releases
(`libssl1.1` is now `libssl3t64`) make one surviving CVE count as both fixed and new here:

{table(status_header, status("pair_status"))}

"Combined" treats both images as one fleet: an ID counts as fixed only if it is gone from both.

## Newly introduced CRITICAL / HIGH

Each image is compared with its own baseline. "new CVE" was not there at all. "existing CVE,
new package" was already present in a different package, so it survived the upgrade.

{table(["Image", "Severity", "ID", "Kind", "Packages", "Fix available"], new) if new else "None."}

Not all of these are new risk:

- **`msgpack` and `urllib3` are bundled inside `pip`.** The baseline's pip 23.0.1 bundles older
  copies of both, but only the newer pip ships an SBOM (`pip/_vendor/bom.cdx.json`) that lets
  Trivy see them. Their absence from the baseline means "not visible", not "not vulnerable".
- **The `util-linux` CVEs** are reported for Debian 11 and 13 but not 12, so they appear as new
  for python-3.8 (Debian 12 to 13) and as existing for sample-app (Debian 11 to 13).

## How to read these numbers

- **The combined figure is dominated by python-3.8**, which has most of the findings.
- **Removing packages did much of the work**, not just patching. Fewer packages means a smaller
  attack surface.
- **Both patched images share a base image**, and all remaining findings come from it. The
  sample app's upgraded Python dependencies have none.
- **CRITICAL + HIGH findings left with a fix available:** {fixable}.
- **Fewer findings is not proof of safety.** Trivy matches known vulnerable versions; it does
  not test whether they are exploitable.
"""


def image_refs(conn):
    refs = defaultdict(dict)
    for name, scan_type, ref in conn.execute("SELECT image_name, scan_type, image_ref FROM scans"):
        refs[name][scan_type] = f"`{ref}`"
    return {n: (r.get("baseline"), r.get("rescan")) for n, r in sorted(refs.items())}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also save the report to this file")
    args = parser.parse_args()

    with connect() as conn:
        results = compare_all(conn)
        refs = image_refs(conn)
    if not results:
        parser.error("no image has both a baseline and a rescan loaded")

    dates = db_dates()
    if warning := db_warning(dates):
        print(f"WARNING: {warning}", file=sys.stderr)
    text = report(results, refs, dates)
    print(text)
    if args.output:
        args.output.write_text(text)


if __name__ == "__main__":
    main()
