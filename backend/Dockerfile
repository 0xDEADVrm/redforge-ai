# REDFORGE AI backend (API + Celery worker share this image)
FROM python:3.12-slim AS base

ARG INSTALL_PD_TOOLS=true
ARG PD_SUBFINDER=2.6.7
ARG PD_HTTPX=1.6.9
ARG PD_NUCLEI=3.3.7
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap tshark ca-certificates curl unzip \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery tools (subfinder, httpx as pd-httpx, nuclei). Set INSTALL_PD_TOOLS=false to skip.
RUN case "$INSTALL_PD_TOOLS" in true|1|yes) ;; *) exit 0 ;; esac; set -eux; arch=$(dpkg --print-architecture); \
      for spec in "subfinder:$PD_SUBFINDER" "httpx:$PD_HTTPX" "nuclei:$PD_NUCLEI"; do \
        name=${spec%%:*}; ver=${spec##*:}; \
        curl -fsSL -o /tmp/$name.zip "https://github.com/projectdiscovery/$name/releases/download/v$ver/${name}_${ver}_linux_${arch}.zip"; \
        unzip -o /tmp/$name.zip $name -d /tmp/pd && rm /tmp/$name.zip; done; \
      mv /tmp/pd/subfinder /tmp/pd/nuclei /usr/local/bin/ && mv /tmp/pd/httpx /usr/local/bin/pd-httpx

RUN useradd --create-home --uid 10001 redforge \
    && mkdir -p /data/evidence /data/uploads /data/reports /data/cache \
    && chown -R redforge:redforge /data
WORKDIR /app
COPY pyproject.toml ./
COPY redforge ./redforge
RUN pip install --no-cache-dir ".[cloud,pdf]"
COPY tests ./tests

USER redforge
RUN if command -v nuclei >/dev/null; then nuclei -update-templates -silent || true; fi
ENV REDFORGE_EVIDENCE_DIR=/data/evidence REDFORGE_UPLOAD_DIR=/data/uploads \
    REDFORGE_REPORT_DIR=/data/reports REDFORGE_CACHE_DIR=/data/cache
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD curl -fs http://localhost:8000/api/health || exit 1
CMD ["uvicorn", "redforge.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
