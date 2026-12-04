# Living Threat Intelligence Platform Dockerfile
# Base image pinned by digest (python:3.12-slim-bookworm multi-arch index). Update the digest on purpose, not by accident.
FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# No compiler, no curl, no apt packages. Every runtime dependency ships as a binary wheel, and
# --only-binary makes the build fail loudly instead of falling back to a source build.
WORKDIR /app
COPY requirements.txt .
RUN pip install --only-binary=:all: -r requirements.txt

# Application code is owned by root and is read only for the service user
COPY __init__.py log_redact.py security.py ioc.py platform.py feeds.py plugins.py auto_updater.py live_feeds.py enrichment.py api.py main.py /app/living_intel/

# Fixed numeric uid so volume permissions and Kubernetes runAsNonRoot checks are predictable
RUN groupadd --system --gid 10001 livingintel \
    && useradd --system --uid 10001 --gid livingintel --no-create-home --shell /usr/sbin/nologin livingintel \
    && mkdir -p /usr/share/GeoIP /var/log/living_intel /app/data \
    && chown -R livingintel:livingintel /var/log/living_intel /app/data

# GeoIP databases are provided by the geoip-updater container at runtime

USER 10001:10001

EXPOSE 8080

# The probe needs no extra tools. /api/v1/health answers 503 when startup failed, which makes urlopen raise.
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/health', timeout=5)"]

CMD ["python", "-m", "living_intel.main"]
