# Patched image: supported base (Python 3.13 on Debian 13) and current dependencies.
# Uses the same main.py as the vulnerable image. Build from the repo root:
#   docker build --pull --no-cache -f sample-app/patched/Dockerfile -t vuln-sample-app:rescan-2 sample-app
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

# Debian security updates released since the base image was built. This depends on the
# build date, so build with --no-cache to pick up the latest.
RUN apt-get update \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY patched/requirements.txt .

# The app does not install packages at runtime, so remove the installers (and the copy of
# pip that ensurepip bundles): less to patch, and fewer tools for an attacker.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y --root-user-action=ignore setuptools wheel pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip
COPY main.py .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
