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
    """Return {image: {"baseline": [Finding], "rescan": [Finding]}} for fully scanned images.

    Uses the latest scan of each type.
    """
    images = defaultdict(dict)
    for image, scan_type in conn.execute("SELECT image_name, scan_type FROM latest_scans"
                                         " ORDER BY 1, 2"):
        images[image][scan_type] = []
    rows = conn.execute(
        "SELECT scan_type, image_name, cve_id, package_name, severity, fixed_version"
        " FROM prioritized_findings ORDER BY image_name, priority_rank")
    for scan_type, *rest in rows:
        images[rest[0]][scan_type].append(Finding(*rest))
    return {name: scans for name, scans in images.items() if len(scans) == 2}


def load_rescans(conn):
    """Return {image: [findings of each rescan, oldest first]}."""
    rescans = defaultdict(dict)
    rows = conn.execute(
        "SELECT s.scan_id, s.image_name, f.cve_id, f.package_name, f.severity, f.fixed_version"
        " FROM scans s LEFT JOIN findings f USING (scan_id)"
        " WHERE s.scan_type = 'rescan' ORDER BY s.image_name, s.scanned_at")
    for scan_id, *rest in rows:
        found = rescans[rest[0]].setdefault(scan_id, [])
        if rest[1] is not None:  # a clean scan has no findings
            found.append(Finding(*rest))
    return {name: list(scans.values()) for name, scans in rescans.items()}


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


def compare_images(images):
    """Return {image: comparison}, plus "combined" treating all images as one fleet."""
    results = {name: compare(s["baseline"], s["rescan"]) for name, s in images.items()}
    if results:
        results["combined"] = compare(
            [f for s in images.values() for f in s["baseline"]],
            [f for s in images.values() for f in s["rescan"]])
    return results


def compare_all(conn):
    return compare_images(load_findings(conn))


def compare_iteration_1(conn):
    """The same comparison, but using each image's first rescan."""
    images, rescans = load_findings(conn), load_rescans(conn)
    return compare_images({name: {"baseline": s["baseline"], "rescan": rescans[name][0]}
                           for name, s in images.items()})


def iteration_rows(conn):
    """One row per scan for every image that was rescanned more than once."""
    images, rescans = load_findings(conn), load_rescans(conn)
    rows = []
    for name in images:
        if len(rescans[name]) < 2:
            continue
        baseline = images[name]["baseline"]
        stages = [("baseline", baseline)] + [
            (f"iteration {i}", found) for i, found in enumerate(rescans[name], 1)]
        for label, found in stages:
            severities = Counter(f.severity for f in found)
            ch = (len(critical_high(baseline)), len(critical_high(found)))
            rows.append({
                "Image": name, "Scan": label, "Total": len(found),
                **{s: severities[s] for s in SEVERITIES},
                "Fixable (all)": sum(f.fixed_version is not None for f in found),
                "Fixable (CRITICAL + HIGH)":
                    sum(f.fixed_version is not None for f in critical_high(found)),
                "CRITICAL + HIGH reduction": "-" if label == "baseline" else pct(ch)})
    return rows


def iteration_status(conn):
    """What each repeat rescan changed compared with the rescan before it."""
    return [[name, f"{i} to {i + 1}", *count_status(ids(old), ids(new)).values()]
            for name, scans in load_rescans(conn).items()
            for i, (old, new) in enumerate(zip(scans, scans[1:]), 1)]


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
    """Return {scan folder: vulnerability DB date} for every scan."""
    scans = ROOT / "scans"
    return {str(path.parent.relative_to(scans)):
            json.loads(path.read_text())["trivy"]["VulnerabilityDB"]["UpdatedAt"]
            for path in sorted(scans.rglob("metadata.json"))}


def db_warning(dates):
    if len(set(dates.values())) == 1:
        return None
    listed = ", ".join(f"{scan}: {date}" for scan, date in dates.items()) or "none recorded"
    return (f"Vulnerability DB dates differ ({listed}), so some changes may come from "
            "DB updates, not patching.")


def pct(before_after):
    value = reduction(*before_after)
    return "n/a" if value is None else f"{value:.1f}%"


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(
        f"{c:,}" if isinstance(c, int) else str(c) for c in line) + " |" for line in lines)


def report(results, first, iterations, status_changes, refs, dates):
    """Build the Markdown report."""
    warning = db_warning(dates)
    db_date = min(dates.values(), default="unknown")[:10]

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
 f"All scans used the same vulnerability DB ({db_date}), so the "
 "differences below do not come from DB updates."}

## What changed

{table(["Image", "Before", "After"], [[n, *pair] for n, pair in refs.items()])}

- **sample-app was patched** in two iterations, with the same `main.py`.
  `scripts/smoke_test.sh` passes on the original and on both iterations.
  1. New base image (Debian 11 to 13, Python 3.9 to 3.13) and upgraded dependencies.
  2. Debian security updates (`apt-get upgrade`), and pip, setuptools and wheel removed from
     the final image, because the app does not need them at runtime.
- **python-3.8 was replaced, not patched:** Python 3.8 is end-of-life, so the remediation is a
  **base-image replacement** with a supported tag. This changes the Python version and drops
  packages the full image includes, such as ImageMagick and kernel headers. An app that needs
  them must add them back and be tested on the new version. It is a stock public image, so it
  is used as published, with no further hardening.

## sample-app: iteration 1 vs iteration 2

{table(list(iterations[0]), [list(r.values()) for r in iterations]) if iterations else "No repeat rescans."}

Unique IDs, iteration to iteration:

{table(["Image", "Iteration", "Fixed", "Still open", "Newly introduced"], status_changes)
 if status_changes else "No repeat rescans."}

CRITICAL + HIGH reduction at **iteration 1**, kept for reference (by findings):

{table(["Image", "Before", "After", "Reduction"], [[n, *r["ch"], pct(r["ch"])] for n, r in first.items()])}

**Everything below uses the latest rescan of each image.**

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

- **`msgpack` and `urllib3`** (python-3.8 only; sample-app iteration 2 removed them) **are
  bundled inside `pip`.** The baseline's pip 23.0.1 bundles older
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
- **sample-app has nothing left that can be patched today.** What remains has no fix in
  Debian 13 yet, so it is residual risk: track it, rescan regularly, mitigate or accept it.
- **`apt-get upgrade` depends on the build date**, so rebuilding later can give a different
  result. Regular rebuilds are what keep an image patched.
- **CRITICAL + HIGH findings left with a fix available:** {fixable}.
- **Fewer findings is not proof of safety.** Trivy matches known vulnerable versions; it does
  not test whether they are exploitable.
"""


def image_refs(conn):
    refs = defaultdict(dict)
    for name, scan_type, ref in conn.execute("SELECT image_name, scan_type, image_ref FROM latest_scans"):
        refs[name][scan_type] = f"`{ref}`"
    return {n: (r.get("baseline"), r.get("rescan")) for n, r in sorted(refs.items())}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="also save the report to this file")
    args = parser.parse_args()

    with connect() as conn:
        results = compare_all(conn)
        first = compare_iteration_1(conn)
        iterations = iteration_rows(conn)
        status_changes = iteration_status(conn)
        refs = image_refs(conn)
    if not results:
        parser.error("no image has both a baseline and a rescan loaded")

    dates = db_dates()
    if warning := db_warning(dates):
        print(f"WARNING: {warning}", file=sys.stderr)
    text = report(results, first, iterations, status_changes, refs, dates)
    print(text)
    if args.output:
        args.output.write_text(text)


if __name__ == "__main__":
    main()
