# SecureRoot VAPT360 web front end: Vite build served by unprivileged nginx.
#
#   docker build -t vapt360-frontend:<version> frontend
#   docker build --build-arg VITE_API_BASE_URL=https://api.example.com -t ... frontend   # only for a split origin
#
# API origin. src/services/api.ts uses `import.meta.env.VITE_API_BASE_URL ?? "http://127.0.0.1:8000"` and the
# services call absolute paths such as /api/v1/auth/login. Production is same-origin behind the reverse proxy
# (/api/* -> api), so the default build argument is the EMPTY string: requests then go to "/api/v1/..." on the
# page's own origin. Leaving the variable UNSET would bake in the development default http://127.0.0.1:8000.
# If a different origin is ever used, add it to connect-src in nginx.conf and to CORS_ORIGINS on the API.
#
# Images pinned by TAG for review. RELEASE BUILDS MUST PIN BY DIGEST (image@sha256:...).

ARG NODE_IMAGE=node:22.19.0-alpine3.22
ARG NGINX_IMAGE=nginxinc/nginx-unprivileged:1.28.0-alpine3.21

# --- Stage 1: build -------------------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS build
WORKDIR /app
ENV CI=true \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_UPDATE_NOTIFIER=false
COPY package.json package-lock.json ./
# Exact lockfile install; lifecycle scripts of dependencies are not needed for a Vite build.
RUN npm ci --ignore-scripts
COPY . .
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
# `npm run build` = `tsc -b && vite build` (type check, then bundle into dist/).
RUN npm run build

# --- Stage 2: serve -------------------------------------------------------------------------------------------
FROM ${NGINX_IMAGE} AS runtime
LABEL org.opencontainers.image.title="vapt360-frontend" \
      org.opencontainers.image.description="SecureRoot VAPT360 single-page application (static, nginx)"
# The image runs as uid 101 (nginx) and listens on 8080. Its default server is replaced; nothing else changes.
COPY --chown=root:root nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build --chown=root:root /app/dist /usr/share/nginx/html
ENV NGINX_ENTRYPOINT_QUIET_LOGS=1
USER 101
EXPOSE 8080
# busybox wget is part of the alpine base.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/healthz"]
