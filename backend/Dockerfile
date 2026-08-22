# syntax=docker/dockerfile:1
#
# PhishScan backend — production image.
#
# Two stages: build a virtualenv with the pinned runtime dependencies, then
# copy just that venv and the application source into a slim final image.
# No compilers, caches, or dev/test tooling ship in the final image.
#
# Builds identically under Docker and Podman:
#   docker build -t phishscan-backend .
#   podman build -t phishscan-backend .

FROM python:3.12-slim AS builder

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

FROM python:3.12-slim AS runtime

# Metadata only — no secrets, no build args baked into the image.
LABEL org.opencontainers.image.title="PhishScan Backend" \
      org.opencontainers.image.description="PhishScan investigation API (FastAPI)"

RUN groupadd --system phishscan && useradd --system --gid phishscan --create-home phishscan

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY src ./src

# Durable storage lives here (see PHISHSCAN_PERSISTENCE_PATH). Created and
# chowned at build time because the container runs as a non-root user that
# cannot create it at runtime; declared a VOLUME so investigation history
# and reports survive `podman-compose down` unless the volume is removed.
RUN mkdir -p /app/var && chown -R phishscan:phishscan /app/var
VOLUME ["/app/var"]

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER phishscan

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2)" || exit 1

CMD ["uvicorn", "app.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000"]
