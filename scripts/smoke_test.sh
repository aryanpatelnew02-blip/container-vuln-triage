#!/usr/bin/env bash
# Check that the sample app still works. Usage: scripts/smoke_test.sh <image>
set -euo pipefail

image="${1:?usage: $0 <image>}"
tmp="$(mktemp -d)"
container=""
cleanup() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null; fi
  rm -rf "$tmp"
}
trap cleanup EXIT

container="$(docker run -d -p 127.0.0.1::8000 "$image")"
url="http://$(docker port "$container" 8000/tcp | head -1)"

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then
    echo "PASS  $1: $3"
  else
    echo "FAIL  $1: expected '$2', got '$3'" >&2
    docker logs --tail 20 "$container" >&2
    exit 1
  fi
}

echo "Smoke testing $image"
curl -sS -o /dev/null --retry 20 --retry-delay 1 --retry-all-errors "$url/health" 2>/dev/null

check "GET /health" '{"status":"ok"}' "$(curl -sS "$url/health")"
check "GET /" '<h1>Hello world</h1>' "$(curl -sS "$url/")"
check "GET /?name=<b> is escaped" '<h1>Hello &lt;b&gt;</h1>' "$(curl -sS "$url/?name=%3Cb%3E")"

docker exec "$container" python -c "
import sys
from PIL import Image
Image.new('RGB', (500, 500), 'red').save(sys.stdout.buffer, 'PNG')" > "$tmp/in.png"
code="$(curl -sS -o "$tmp/out.png" -w '%{http_code} %{content_type}' -F "image=@$tmp/in.png" "$url/thumbnail")"
check "POST /thumbnail status" '200 image/png' "$code"
check "POST /thumbnail output" 'PNG image data, 128 x 128, 8-bit/color RGB, non-interlaced' "$(file -b "$tmp/out.png")"
check "POST /thumbnail without a file" '422' "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$url/thumbnail")"
