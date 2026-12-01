FROM aquasec/trivy:0.76.2 AS trivy

FROM node:22-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && cp -r src/db/migrations dist/db/migrations

# Runs the typecheck and the tests: docker compose run --rm test
FROM build AS test
COPY test ./test
COPY vitest.config.ts ./
CMD ["sh", "-c", "npm run typecheck && npm test"]

FROM node:22-bookworm-slim
# Trivy needs CA certificates to reach registries over HTTPS.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
ENV NODE_ENV=production TRIVY_CACHE_DIR=/home/node/.cache/trivy
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --from=build /app/dist ./dist
# A new named volume copies this directory's ownership, so the non-root user can write to it.
RUN mkdir -p "$TRIVY_CACHE_DIR" && chown -R node:node /home/node/.cache
USER node
EXPOSE 3000
CMD ["node", "dist/index.js"]
