#!/usr/bin/env bash
# Scan both images with Trivy and save JSON under scans/<type>/.
# Usage: scripts/scan.sh baseline
#        scripts/scan.sh rescan [iteration]
# Iteration 2 and up scans only our own image (vuln-sample-app:rescan-N), into
# scans/rescan/iteration-N/, so earlier results are kept.
# Override targets with SAMPLE_IMAGE / PUBLIC_IMAGE.
set -euo pipefail

scan_type="${1:-}"
iteration="${2:-1}"
case "$scan_type" in
  baseline|rescan) ;;
  *) echo "Usage: $0 baseline | rescan [iteration]" >&2; exit 2 ;;
esac
if ! [[ "$iteration" =~ ^[1-9][0-9]*$ ]] || { [ "$scan_type" = baseline ] && [ "$iteration" != 1 ]; }; then
  echo "Iteration must be a positive number, and only applies to rescan" >&2; exit 2
fi

# Releases compromised in the March 2026 supply-chain attack (GHSA-69fq-xp46-6x23).
trivy_version="$(trivy --version | awk '/^Version:/ {print $2; exit}')"
case "$trivy_version" in
  0.69.4|0.69.5|0.69.6) echo "Refusing to run compromised Trivy $trivy_version" >&2; exit 1 ;;
  "") echo "Could not determine Trivy version" >&2; exit 1 ;;
esac

suffix=""
[ "$iteration" = 1 ] || suffix="-$iteration"
SAMPLE_IMAGE="${SAMPLE_IMAGE:-vuln-sample-app:$scan_type$suffix}"
db_args=()
if [ "$scan_type" = rescan ]; then
  # python:3.8 is end-of-life, so its remediation is a supported base image.
  PUBLIC_IMAGE="${PUBLIC_IMAGE:-python:3.13-slim}"
  # Keep the cached vulnerability DB so before/after differences come from patching.
  db_args=(--skip-db-update)
else
  PUBLIC_IMAGE="${PUBLIC_IMAGE:-python:3.8}"
fi
out="$(cd "$(dirname "$0")/.." && pwd)/scans/$scan_type"
[ "$iteration" = 1 ] || out="$out/iteration-$iteration"
mkdir -p "$out"

scan() { # image, output file name; temp file so a failed scan never leaves a partial result
  echo "Scanning $1 with Trivy $trivy_version..."
  trivy image --quiet --image-src docker --scanners vuln --format json --timeout 20m "${db_args[@]}" \
    --output "$out/.$2.tmp" "$1"
  mv "$out/.$2.tmp" "$out/$2"
  gzip -9nc "$out/$2" > "$out/$2.gz"  # the committed copy; raw JSON is gitignored
}
scan "$SAMPLE_IMAGE" sample-app.json
images=("$SAMPLE_IMAGE")
# The file name is the image's stable name, so before and after can be paired.
if [ "$iteration" = 1 ]; then
  scan "$PUBLIC_IMAGE" python-3.8.json
  images+=("$PUBLIC_IMAGE")
fi

# Record what was scanned and with which vulnerability DB, so later comparisons
# can tell a patch effect from a DB update.
jq -n --arg type "$scan_type" \
  --argjson trivy "$(trivy version --format json)" \
  --argjson images "$(docker image inspect "${images[@]}" \
      | jq '[.[] | {tags: .RepoTags, id: .Id, digests: .RepoDigests}]')" \
  '{scan_type: $type, trivy: $trivy, images: $images}' > "$out/metadata.json"
echo "Saved to $out"
