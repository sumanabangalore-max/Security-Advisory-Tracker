# Multi-stage build for full-stack Node.js Express + React/Vite application
# Uses node:22-slim (Debian glibc) matching @vitejs/plugin-react & workspace Node 22, avoiding Alpine musl/IPv6 DNS stalls
ARG NODE_BASE=node:22-slim
FROM ${NODE_BASE} AS builder

WORKDIR /app

# Support optional corporate proxy build args and propagate to container environment
ARG HTTP_PROXY
ARG HTTPS_PROXY
ARG NO_PROXY

ENV HTTP_PROXY=${HTTP_PROXY} \
    HTTPS_PROXY=${HTTPS_PROXY} \
    NO_PROXY=${NO_PROXY} \
    http_proxy=${HTTP_PROXY} \
    https_proxy=${HTTPS_PROXY} \
    no_proxy=${NO_PROXY} \
    NODE_ENV=development \
    NODE_OPTIONS="--dns-result-order=ipv4first" \
    NODE_TLS_REJECT_UNAUTHORIZED=0 \
    NPM_CONFIG_STRICT_SSL=false \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_MAXSOCKETS=2 \
    NPM_CONFIG_FETCH_TIMEOUT=60000

# Copy files (dist is included from workspace for instant offline builds)
COPY . .

# Ensure lockfile strictly points to registry.npmjs.org (without altering JSON structure)
RUN sed -i 's|https://registry.yarnpkg.com/|https://registry.npmjs.org/|g' package-lock.json 2>/dev/null || true \
    && sed -i 's|https://registry.npmmirror.com/|https://registry.npmjs.org/|g' package-lock.json 2>/dev/null || true

# Intelligent build detection:
# 1. If pre-built dist/index.html and dist/server.cjs exist, use them directly (Zero-Network Build)
# 2. Otherwise, install dependencies (including devDependencies for Vite/esbuild) and compile from source
RUN set -e; \
    if [ -f "dist/index.html" ] && [ -f "dist/server.cjs" ]; then \
        echo "================================================================="; \
        echo "✓ Pre-built production bundle detected in dist/ directory!"; \
        echo "✓ Skipping container npm network downloads (Zero-Network Build)."; \
        echo "================================================================="; \
    else \
        echo "No pre-built bundle found in dist/. Installing from registry.npmjs.org..."; \
        # If host passed a localhost/127.0.0.1 proxy URL, translate to host.docker.internal if resolvable \
        if [ -n "${HTTP_PROXY:-}" ]; then \
            FIXED_HTTP_PROXY="${HTTP_PROXY}"; \
            if getent hosts host.docker.internal >/dev/null 2>&1; then \
                FIXED_HTTP_PROXY=$(printf "%s" "${HTTP_PROXY}" | sed -E 's|://(127\.0\.0\.1|localhost)|://host.docker.internal|g'); \
            fi; \
            export HTTP_PROXY="${FIXED_HTTP_PROXY}" http_proxy="${FIXED_HTTP_PROXY}"; \
            npm config set proxy "${FIXED_HTTP_PROXY}" || true; \
        fi; \
        if [ -n "${HTTPS_PROXY:-}" ]; then \
            FIXED_HTTPS_PROXY="${HTTPS_PROXY}"; \
            if getent hosts host.docker.internal >/dev/null 2>&1; then \
                FIXED_HTTPS_PROXY=$(printf "%s" "${HTTPS_PROXY}" | sed -E 's|://(127\.0\.0\.1|localhost)|://host.docker.internal|g'); \
            fi; \
            export HTTPS_PROXY="${FIXED_HTTPS_PROXY}" https_proxy="${FIXED_HTTPS_PROXY}"; \
            npm config set https-proxy "${FIXED_HTTPS_PROXY}" || true; \
        fi; \
        npm config set registry https://registry.npmjs.org/; \
        npm config set strict-ssl false || true; \
        npm config set audit false || true; \
        npm config set fund false || true; \
        npm config set maxsockets 2 || true; \
        npm config set fetch-retries 5 || true; \
        npm config set fetch-retry-mintimeout 3000 || true; \
        npm config set fetch-retry-maxtimeout 15000 || true; \
        npm config set fetch-timeout 60000 || true; \
        if ! (npm ci --include=dev --no-audit --no-fund --loglevel=warn || npm install --include=dev --no-audit --no-fund --loglevel=warn); then \
            echo "================================================================="; \
            echo "ERROR: npm install from registry.npmjs.org failed inside container!"; \
            echo "Recent npm log output:"; \
            cat /root/.npm/_logs/*-debug-*.log 2>/dev/null | tail -n 30 || true; \
            echo "-----------------------------------------------------------------"; \
            echo "Your Docker container cannot reach registry.npmjs.org (even if host tnc works)."; \
            echo "FIX: Run on your VM host where registry.npmjs.org IS reachable:"; \
            echo "  npm install && npm run build"; \
            echo "Then run: docker compose up -d --build"; \
            echo "================================================================="; \
            exit 1; \
        fi; \
        echo "✓ npm dependencies installed. Running production build (vite + esbuild)..."; \
        npm run build; \
    fi

# Production-ready thin image
FROM ${NODE_BASE}

WORKDIR /app

# Copy package manifests
COPY package*.json ./

# Copy built frontend & server bundles, plus inventory data
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/inventory ./inventory

# Expose port 3000 (standard port for Express)
EXPOSE 3000

ENV NODE_ENV=production \
    PORT=3000 \
    NODE_OPTIONS="--dns-result-order=ipv4first" \
    NODE_TLS_REJECT_UNAUTHORIZED=0

# Start the bundled Express server directly
CMD ["node", "dist/server.cjs"]
