# Container Vulnerability Triage

[![Trivy scan](https://github.com/aryanpatelnew02-blip/container-vuln-triage/actions/workflows/trivy-scan.yml/badge.svg?branch=main)](https://github.com/aryanpatelnew02-blip/container-vuln-triage/actions/workflows/trivy-scan.yml)

Scans container images with Trivy, loads the findings into PostgreSQL, ranks what to fix first,
and checks that patching worked by rescanning and comparing CVE by CVE.

**17,134 baseline findings (10,982 unique CVEs) prioritized across two images.**

**Result: CRITICAL + HIGH findings fell 97.1% across two images (79.7% for the app I patched,
98.2% for the public image I replaced), and no CRITICALs remain.** [Full results](docs/results.md)

> **Warning:** the image in `sample-app/` is vulnerable on purpose. Do not deploy it.

## How it works

```mermaid
flowchart LR
    subgraph images [Container images]
        A["sample-app<br/>(FastAPI)"]
        B["python:3.8"]
    end
    A --> T["Trivy<br/>scripts/scan.sh"]
    B --> T
    T -->|JSON| P["Parse and load<br/>triage/parse_load.py"]
    P --> DB[("PostgreSQL")]
    DB --> R["SQL reports<br/>sql/reports.sql"]
    DB --> D["Streamlit dashboard<br/>dashboard/app.py"]
    DB --> C["Before/after comparison<br/>triage/compare.py"]
    C -->|patch and rescan| T
    G["GitHub Actions"] -->|every push| S["Build, scan and gate<br/>the patched image"]
```

1. **Scan:** Trivy lists the packages in each image and matches their versions to known CVEs.
2. **Load:** the parser streams the JSON (up to 82 MB) into PostgreSQL in under 40 MB of memory.
3. **Prioritize:** a SQL view ranks findings by severity, fixability and CVSS score.
4. **Patch and verify:** upgrade, smoke test, rescan, and compare.
5. **Prevent:** CI scans every push and blocks fixable CRITICALs.

**Tech stack:** Python 3.12, Trivy 0.77.0, PostgreSQL 16, psycopg 3, ijson, pandas, Streamlit,
Altair, Docker Compose, GitHub Actions.

## Results

CRITICAL + HIGH findings:

| Image | Before | After | Reduction |
|---|---:|---:|---:|
| sample-app | 232 | 47 | **79.7%** |
| python-3.8 | 3,458 | 61 | **98.2%** |
| Combined | 3,690 | 108 | **97.1%** |

- **sample-app was patched:** new base image, upgraded dependencies, same application code. A
  smoke test passes on every version.
- **python-3.8 was replaced, not patched:** Python 3.8 is end-of-life, so the fix is moving to
  `python:3.13-slim`. Much of its drop comes from shipping fewer packages.
- **The combined number is mostly python-3.8**, so read the per-image numbers too.

### sample-app, by iteration

| Scan | Total | CRITICAL | HIGH | Fixable | CRITICAL + HIGH reduction |
|---|---:|---:|---:|---:|---:|
| Baseline | 692 | 15 | 217 | 200 | - |
| Iteration 1: new base image and dependencies | 254 | 0 | 61 | 66 | 73.7% |
| Iteration 2: Debian security updates, `pip` removed | 188 | 0 | 47 | 0 | **79.7%** |

After iteration 1 the rescan still showed fixable findings, so I patched again. What remains has
no fix available yet: residual risk to track, mitigate or formally accept.

All scans used the same vulnerability database (2026-12-10), so database updates do not explain
the differences.

## Dashboard

### Before vs after

![Before vs after comparison](docs/screenshots/rescan-before-after.png)

<details>
<summary>sample-app: baseline and rescan</summary>

**Baseline**

![sample-app baseline](docs/screenshots/baseline-sample-app.png)

**Rescan (iteration 2)**

![sample-app rescan](docs/screenshots/rescan-sample-app.png)

</details>

<details>
<summary>python-3.8: baseline and rescan</summary>

**Baseline (`python:3.8`)**

![python-3.8 baseline](docs/screenshots/baseline-python-3.8.png)

**Rescan (`python:3.13-slim`)**

![python-3.8 rescan](docs/screenshots/rescan-python-3.8.png)

</details>

## Prioritization

Findings are ranked by the `prioritized_findings` view in [db/schema.sql](db/schema.sql):

```sql
ORDER BY array_position(
             ARRAY['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'], severity),
         (fixed_version IS NOT NULL) DESC,
         cvss_score DESC NULLS LAST,
         cve_id, package_name, id
```

| Order | Rule | Why |
|---|---|---|
| 1 | Severity | `array_position` gives the real order; sorting the text would put LOW above MEDIUM |
| 2 | Fixable first | Within a severity, start with what you can fix today |
| 3 | CVSS score, highest first | Breaks ties. `NULLS LAST` because PostgreSQL would otherwise list unscored findings first |
| 4 | ID, package, row | Keeps the order the same on every run |

**Example:** ranks 10 and 11 in the sample-app baseline are both CRITICAL, and the lower score
comes first:

| Rank | ID | Package | CVSS | Fixed in |
|---:|---|---|---:|---|
| 10 | CVE-2023-50447 | Pillow 8.1.0 | **8.1** | 10.2.0 |
| 11 | CVE-2019-8457 | libdb5.3 | **9.8** | no fix available |

Rank 10 wins because upgrading Pillow removes it today. Rank 11 has no patch to apply, so it
needs mitigation or a new base image instead.

**Scores:** NVD's CVSS v3 score is used when there is one. Otherwise the score is derived from
the severity label (CRITICAL 9.0, HIGH 7.0, MEDIUM 4.0, LOW 0.1), and `score_source` says which.

### Sample output

Selected rows from the sample-app baseline:

| Rank | ID | Package | Fixed in | Severity | CVSS | Source |
|---:|---|---|---|---|---:|---|
| 1 | CVE-2021-25289 | Pillow 8.1.0 | 8.1.1 | CRITICAL | 9.8 | nvd |
| 8 | CVE-2026-42010 | libgnutls30 | 3.7.1-5+deb11u10 | CRITICAL | 9.8 | nvd |
| 10 | CVE-2023-50447 | Pillow 8.1.0 | 10.2.0 | CRITICAL | 8.1 | nvd |
| 11 | CVE-2019-8457 | libdb5.3 | none | CRITICAL | 9.8 | nvd |
| 16 | CVE-2021-25287 | Pillow 8.1.0 | 8.2.0 | HIGH | 9.1 | nvd |

## Setup

Tested on WSL2 Ubuntu 24.04 with Docker Desktop.

1. **WSL2 and Docker:** in Windows PowerShell run `wsl --install -d Ubuntu-24.04`. Install
   [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) and enable
   **Settings > Resources > WSL integration** for Ubuntu. Run everything below inside Ubuntu.

2. **Tools:**

   ```bash
   sudo apt-get update
   sudo apt-get install -y git jq curl file gnupg python3-venv
   ```

3. **Trivy**, from Aqua's signed repository and pinned to a version
   ([why](#security-notes)). This is only needed for scanning:

   ```bash
   curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key \
     | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
   echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
     | sudo tee /etc/apt/sources.list.d/trivy.list
   sudo apt-get update
   sudo apt-get install -y trivy=0.77.0
   ```

4. **Project and Python environment:**

   ```bash
   git clone https://github.com/aryanpatelnew02-blip/container-vuln-triage.git
   cd container-vuln-triage
   python3 -m venv .venv
   .venv/bin/pip install -r requirements.txt
   ```

5. **PostgreSQL**, on `127.0.0.1:5434`:

   ```bash
   cp .env.example .env    # then set your own POSTGRES_PASSWORD in .env
   docker compose up -d --wait
   ```

## Run it

### Quick start: use the saved scans

The scans are in the repo, so this reproduces the results above without scanning anything:

```bash
.venv/bin/python -m triage.parse_load baseline
.venv/bin/python -m triage.parse_load rescan
.venv/bin/streamlit run dashboard/app.py    # http://localhost:8501
```

SQL reports and the before/after comparison:

```bash
docker compose exec -T db sh -c 'psql -U $POSTGRES_USER -d $POSTGRES_DB' < sql/reports.sql
.venv/bin/python -m triage.compare
```

### Scan from scratch

This **overwrites the saved scans**, and your numbers will differ from mine because the
vulnerability database is updated daily.

```bash
# Baseline
docker build -t vuln-sample-app:baseline sample-app
docker pull python:3.8
scripts/scan.sh baseline

# Patch, and check the app still works
docker build --no-cache -f sample-app/patched/Dockerfile -t vuln-sample-app:rescan sample-app
docker pull python:3.13-slim
scripts/smoke_test.sh vuln-sample-app:rescan

# Verify
rm -r scans/rescan/iteration-2    # my second iteration, so it is not mixed with your results
scripts/scan.sh rescan
```

Then run the quick start commands. If you already loaded my scans, first run
`docker compose down -v` (this deletes the database) and `docker compose up -d --wait`.

To patch again, build `vuln-sample-app:rescan-2` and run `scripts/scan.sh rescan 2`. Rescans reuse
the cached vulnerability database, so differences come from patching.

## CI

[trivy-scan.yml](.github/workflows/trivy-scan.yml) runs on every push and pull request. It builds
the patched image, smoke tests it, scans it, saves the JSON report and sends results to GitHub
code scanning.

**It fails only on CRITICAL findings that have a fix.** A failed build should be something you
can act on. Blocking on unfixable CRITICALs would stop all work, including security fixes, and
teach people to bypass the gate. Unfixable findings still appear in code scanning.

## Limitations

- **Version matching only.** Trivy compares package versions with known CVEs. It does not test
  exploits, and it misses software not installed as a package, such as the Python interpreter in
  these images.
- **No reachability analysis.** A finding means the vulnerable version is present, not that the
  app ever runs the vulnerable code.
- **CVSS is not risk.** It rates technical severity. It knows nothing about exposure, the value
  of the data, existing controls, or whether attackers are using the flaw.
- **Many scores are estimates.** Only about 39% of baseline findings had an NVD v3 score. Derived
  scores sit at the bottom of their severity band and add nothing beyond the label.
- **Counts can mislead.** One CVE in ten packages is ten findings. `linux-libc-dev` (kernel
  headers) is 58% of the python-3.8 baseline, yet containers use the host's kernel.
- **A snapshot in time.** New CVEs appear daily, so an image goes stale without any code change.

## Security notes

**Scanners are part of the attack surface.** In March 2026 attackers used stolen credentials to
publish malicious Trivy releases (0.69.4, then 0.69.5 and 0.69.6 on Docker Hub), and compromised
the `trivy-action` and `setup-trivy` GitHub Actions
([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).
What this project does about it:

- **Actions are pinned to full commit SHAs.** A tag like `v4` can be moved to malicious code; a
  commit SHA cannot. Dependabot opens pull requests to update the pins.
- **CI installs Trivy directly**, not through a third-party action, and checks it against a
  SHA-256 hash stored in the workflow. Dependabot cannot update this, so bump the version and
  hash together by hand.
- **`scripts/scan.sh` refuses to run** the compromised versions.
- **CI has least privilege:** read the code, write scan results, nothing else.

Pinning stops a trusted version from changing underneath you. It does not prove the pinned
version was safe in the first place.

Also: the database and dashboard listen on localhost only, and secrets stay in `.env`, which is
gitignored. GitHub may show Dependabot alerts for `sample-app/requirements.txt`; those old
versions are deliberate.

## License

[MIT](LICENSE)
