# DELIBERATELY OUTDATED: Python 3.9 on Debian 11 (bullseye). Scan target only.
FROM python:3.9-slim-bullseye

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY main.py .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
