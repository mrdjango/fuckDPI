FROM golang:1.24-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config libcap-dev zlib1g-dev libnetfilter-queue-dev libmnl-dev libluajit-5.1-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY upstream/ ./upstream/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nulldpi . && make -C upstream/nfq2

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libnetfilter-queue1 libmnl0 libluajit-5.1-2 nftables procps netcat-openbsd && rm -rf /var/lib/apt/lists/* && useradd --uid 10001 --create-home nulldpi && mkdir -p /data/config /data/state && chown -R 10001:10001 /data
WORKDIR /app
COPY --from=build /out/nulldpi /usr/local/bin/nulldpi
COPY --from=build /src/upstream/nfq2/nfqws2 /app/upstream/nfq2/nfqws2
COPY --from=build /src/upstream/lua/ /app/upstream/lua/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint
ENV XDG_CONFIG_HOME=/data/config XDG_STATE_HOME=/data/state
USER 10001:10001
EXPOSE 8844 8845
ENTRYPOINT ["/usr/local/bin/entrypoint"]
CMD ["serve", "--bind", "0.0.0.0"]
