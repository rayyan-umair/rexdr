# =============================================================================
# REXDR - Frontend
# Dockerfile
#
# Author  : Rayyan Umair
# Date    : 2026-06-20
# Updated : 2026-12-30 - Node 24 (20 no longer gets fixes); npm removed from
#           the final image.
# Updated : 2026-12-09 - Reproducible: `npm ci` from the lockfile, a pinned
#           static server, and a .dockerignore so the host's node_modules and
#           build output never overwrite the container's (a host esbuild
#           binary for another platform breaks the build). Version 2.0.0.
# Stage 1 : Build the React app with Vite
# Stage 2 : Serve the static build with a minimal Node static server
# =============================================================================

FROM node:24-alpine AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY . .
RUN npm run build

FROM node:24-alpine

LABEL maintainer="Rayyan Umair <rayyanxumair@gmail.com>"
LABEL description="REXDR Frontend"
LABEL version="2.0.0"

WORKDIR /app

# npm is only needed to install the server: without it the image carries far
# fewer packages to patch
RUN apk upgrade --no-cache && apk add --no-cache curl \
    && npm install -g serve@14.2.8 --no-audit --no-fund \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
              /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /root/.npm

COPY --from=build /app/dist ./dist

USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:3000 || exit 1

CMD ["serve", "-s", "dist", "-l", "3000"]
