# Hardened ARES X platform image. Builds the embedded React/Tailwind dashboard
# and the Go API/engine binary, then ships a minimal runtime with the Docker
# CLI needed to launch disposable per-task worker containers.
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json web/tsconfig.json ./
RUN npm ci --no-audit --no-fund
COPY web/src ./src
COPY web/dist/index.html ./dist/index.html
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY agent ./agent
COPY db ./db
COPY egress ./egress
COPY grc ./grc
COPY intercept ./intercept
COPY llmpool ./llmpool
COPY llmrec ./llmrec
COPY mcphttp ./mcphttp
COPY ml ./ml
COPY netcap ./netcap
COPY report ./report
COPY sandbox ./sandbox
COPY server ./server
COPY siem ./siem
COPY traffic ./traffic
COPY web/embed.go ./web/embed.go
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ares ./cmd/ares && \
    CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/ares-egress-proxy ./cmd/ares-egress-proxy

FROM alpine:3.21
# docker-cli talks to the mounted Docker/Podman socket to spawn worker containers.
RUN apk add --no-cache ca-certificates docker-cli && adduser -D -H -u 10001 ares
WORKDIR /app
COPY --from=build /out/ares /app/ares
COPY --from=build /out/ares-egress-proxy /app/ares-egress-proxy
COPY skills /app/skills
EXPOSE 8790
ENV ARES_BIND_ADDR=0.0.0.0:8790 \
    DOCKER_CONFIG=/tmp/.docker \
    ARES_SANDBOX=required \
    EGRESS_MODE=enforced \
    ARES_WORKSPACE_ROOT=/var/lib/ares/workspace \
    ARES_DOCKER_SOCKET=/var/run/docker.sock
# By default run unprivileged; compose overrides user to root only where host
# Docker socket access is required (capabilities are still dropped).
USER ares
ENTRYPOINT ["/app/ares"]
