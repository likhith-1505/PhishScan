# syntax=docker/dockerfile:1
#
# PhishScan frontend — production image.
#
# Three stages: install deps, build with Next.js standalone output, then run
# from a minimal image containing only the traced runtime files (no
# node_modules, no source, no build tooling).
#
# NEXT_PUBLIC_API_BASE_URL is inlined into the client bundle at build time —
# Next.js does not read it at container start. Pass it as a build arg if the
# backend lives somewhere other than the default. Leaving it unset builds a
# frontend that runs entirely on its built-in client-side mock data.
#
# Builds identically under Docker and Podman:
#   docker build -t phishscan-frontend --build-arg NEXT_PUBLIC_API_BASE_URL=http://localhost:8000 .
#   podman build -t phishscan-frontend --build-arg NEXT_PUBLIC_API_BASE_URL=http://localhost:8000 .

FROM node:22-slim AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-slim AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .

ARG NEXT_PUBLIC_API_BASE_URL
ENV NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL}
ENV NEXT_TELEMETRY_DISABLED=1

RUN npm run build

FROM node:22-slim AS runtime

LABEL org.opencontainers.image.title="PhishScan Frontend" \
      org.opencontainers.image.description="PhishScan investigation console (Next.js)"

RUN groupadd --system phishscan && useradd --system --gid phishscan --create-home phishscan

WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0

COPY --from=builder /app/public ./public
COPY --from=builder --chown=phishscan:phishscan /app/.next/standalone ./
COPY --from=builder --chown=phishscan:phishscan /app/.next/static ./.next/static

USER phishscan

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD node -e "require('http').get('http://127.0.0.1:3000/', r => process.exit(r.statusCode < 500 ? 0 : 1)).on('error', () => process.exit(1))"

CMD ["node", "server.js"]
