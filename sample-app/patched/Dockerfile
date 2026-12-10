# Patched image: supported base (Python 3.13 on Debian 13) and current dependencies.
# Uses the same main.py as the vulnerable image. Build from the repo root:
#   docker build -f sample-app/patched/Dockerfile -t vuln-sample-app:rescan sample-app
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

WORKDIR /app
COPY patched/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
