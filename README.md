# NullDPI

NullDPI is a command-line tool that attempts to bypass deep packet inspection (DPI) using your direct internet connection. Its default mode runs local HTTP and SOCKS5 proxies without root privileges. An optional Linux packet mode uses an accompanying NFQUEUE engine and requires root.

Results depend on the network, destination, and filtering method. NullDPI cannot make a destination reachable if its IP address is blocked at the TCP connection level.

## How it works

In proxy mode, applications connect to a local HTTP CONNECT or SOCKS5 proxy. NullDPI resolves the destination using DNS over HTTPS (DoH), connects directly, and applies a selected strategy to the first client payload, normally the TLS ClientHello. Both listeners use the same strategy engine:

- HTTP proxy: `127.0.0.1:8844`
- SOCKS5 proxy: `127.0.0.1:8845`

The resolver caches answers and filters common poisoned, private, and loopback addresses, except for `localhost`. If all DoH endpoints fail, it falls back to the system resolver and applies the same filtering. Explicit host mappings can override DNS for selected destinations.

Packet mode is separate from the proxy. It uses nftables and NFQUEUE to pass selected packets to the engine in `upstream/`. This mode changes network rules for the machine and requires root.

## Build

Go 1.22 or later is required:

```bash
go build -o nulldpi .
```

The source in `upstream/` is only needed for packet mode. See [Packet mode](#packet-mode) for its build dependencies.

## Quick start

```bash
./nulldpi start --strategy 'oob:+sni'
curl --proxy http://127.0.0.1:8844 https://example.com/
./nulldpi status
./nulldpi stop
```

The default strategy is `none`. Strategies can affect sites differently; test your actual destination and data transfers on your own network. A per-host strategy saved by `learn` takes precedence over the global strategy when the proxy handles that host.

To configure a shell or an application to use the proxy:

```bash
export http_proxy=http://127.0.0.1:8844
export https_proxy=http://127.0.0.1:8844
# Or configure a SOCKS5 client:
export ALL_PROXY=socks5://127.0.0.1:8845
```

Configure browsers separately if needed. SOCKS5 supports TCP `CONNECT` only; it does not support UDP ASSOCIATE or QUIC. SOCKS5 authentication is optional:

```bash
./nulldpi start --socks-auth 'user:password'
curl --socks5-hostname user:password@127.0.0.1:8845 https://example.com/
```

## Commands

```bash
./nulldpi start                   # Start the HTTP and SOCKS5 proxies
./nulldpi status                  # Show status and client configuration
./nulldpi stop                    # Stop the running instance
./nulldpi restart                 # Restart with saved configuration
./nulldpi strategies              # List strategies
./nulldpi test                    # Test the default targets
./nulldpi test --domains all      # Test all built-in targets
./nulldpi learn                   # Find and save a strategy for each target
./nulldpi learn --reset           # Clear learned strategies
./nulldpi auto                    # Learn per-host strategies and set global strategy to none
./nulldpi start --mode packet --dry-run  # Show packet-mode commands
```

`test`, `auto`, and `learn` accept `--domains` with `default`, `all`, or a list of domains. They ignore saved per-host strategies while evaluating candidates. `learn` stores the first strategy that retrieves a response body for each target in `~/.local/state/nulldpi/learned.json`. It does not establish that large uploads will work.

Configuration is saved in `~/.config/nulldpi/config.json`; the PID and log are stored under `~/.local/state/nulldpi/`. The XDG configuration and state directory variables are supported.

## Proxy options

The following options apply to `start` and are saved for subsequent restarts:

| Option | Purpose |
| --- | --- |
| `--bind ADDRESS` | Proxy listen address; default `127.0.0.1` |
| `--port N` | HTTP proxy port; default `8844` |
| `--socks-port N` | SOCKS5 proxy port; default `8845` |
| `--socks-auth user:password` | Require SOCKS5 username and password |
| `--strategy S` | Global strategy; default `none` |
| `--hosts MAP` | Explicit destination IPs, described below |
| `--doh URLS` | Comma-separated DoH endpoints |
| `--timeout SEC` | Resolver timeout in seconds |
| `--http-mod dcsmix` | Alternate the case of the Host header for plain HTTP |
| `--fake-ttl N` | TTL for a fake packet; default `4` |
| `--fake-md5` | Add a TCP MD5 signature to fake packets |
| `--fake-sni NAME` | SNI used in the fake ClientHello |
| `--mode proxy\|packet` | Select proxy or packet mode |

The default DoH endpoints are `https://1.1.1.1/dns-query` and `https://1.0.0.1/dns-query`.

### Explicit destination IPs

If DNS returns addresses that are unreachable from your network, set a host mapping:

```bash
./nulldpi start --strategy 'oob:+sni' \
  --hosts 'api.tensorgrid.space=104.21.31.104,172.67.176.54'
curl --proxy http://127.0.0.1:8844 https://api.tensorgrid.space/health/
```

The client still uses the original hostname for CONNECT and TLS certificate validation. Separate multiple host mappings with semicolons, for example `one.example=192.0.2.1;two.example=2001:db8::1`. IPs within a mapping are tried in order when establishing TCP. A failure after TCP connects, such as a TLS timeout, does not cause an automatic retry with the next IP. A mapped hostname does not fall back to DNS. Addresses and reachability can change, so verify the IPs for your destination periodically.

The mapping is saved with the proxy configuration. Clear it with `--hosts ''` when starting or restarting. The built-in `test`, `auto`, and `learn` probes use their own resolver and do not apply these mappings.

## Strategies

A position can be an absolute offset or an anchor: `sni`, `sni_mid`, `sni_end`, `host`, `mid`, `end`, or `null`. Offsets such as `3+sni` and `-1+sni_end` are supported. Separate multiple positions with commas and chain steps with `/`.

| Strategy | Behavior |
| --- | --- |
| `none` | Forward without a desync transformation |
| `sni-split[:delay]` | Split in the middle of the SNI |
| `split:<pos>[:delay]` | Split at one or more offsets |
| `tlsrec:<pos>[:delay]` | Split the ClientHello into two TLS records |
| `disorder:<pos>[:delay]` | Send an initial piece with TTL 1 and rely on retransmission |
| `oob:<pos>[:delay]` | Send a TCP urgent byte at the split |
| `chunk:<size>[:delay]` | Split into fixed-size chunks |
| `tlsminor:<ver>` | Change the TLS record minor version |
| `first-byte` | Split after the first byte |
| `fake[:delay]` | Send a fake ClientHello before the real one |

Delays are in milliseconds; the default between chunks is 10 ms. Examples:

```bash
./nulldpi start --strategy 'oob:+sni'
./nulldpi start --strategy 'oob:+sni/chunk:5'
./nulldpi start --strategy 'split:1,3'
```

Most proxy strategies require no special privileges. `fake` requires root or `CAP_NET_RAW`, supports IPv4 destinations only, and can be tuned with the fake-packet options above. The program rejects `fake` at startup when privileges are insufficient. `auto` and `learn` only include fake candidates when privileges are available; learned strategies requiring raw socket access are ignored without those privileges.

On some networks `tlsrec` may allow the handshake but stall later in a transfer. Try another strategy and test the entire operation, including uploads and downloads of the sizes you need.

## Packet mode

Packet mode requires Linux, root, nftables, kernel NFQUEUE support, and a built packet engine. Build the engine with:

```bash
make -C upstream/nfq2
```

Build dependencies include:

- Debian/Ubuntu: `build-essential`, `libcap-dev`, `zlib1g-dev`, `libnetfilter-queue-dev`, `libmnl-dev`, `libluajit-5.1-dev`
- Fedora: `gcc`, `make`, `libcap-devel`, `zlib-devel`, `libnetfilter-queue-devel`, `libmnl-devel`, `luajit-devel`

NullDPI looks for the engine in `upstream/nfq2/` and Lua scripts in `upstream/lua/`. Override these paths with `NULLDPI_ENGINE` and `NULLDPI_LUA_INIT` if necessary:

```bash
export NULLDPI_ENGINE=/path/to/engine
export NULLDPI_LUA_INIT=/path/to/core.lua,/path/to/rules.lua
./nulldpi start --mode packet --dry-run
sudo ./nulldpi start --mode packet
sudo ./nulldpi stop
```

The packet-mode start command creates an `inet nulldpi` nftables table and sends initial TCP 80/443 and UDP 443 packets to NFQUEUE 200. The included example uses `fake` and `multisplit`. Stop removes the engine process and the rules created by NullDPI. Review the dry-run output before using it on a machine carrying other traffic. Packet mode was not tested in the original documented environment.

## Observations and limits

The upstream README reported tests on a Linux network where system DNS returned a private sinkhole address for filtered domains. YouTube, Facebook, and WhatsApp Web returned pages through the proxy with `oob:+sni`; Telegram Web remained unreachable at the TCP/IP level. These observations are specific to that network and do not guarantee success elsewhere. The upstream test reads response data to help detect stalled downloads, but it is not a complete upload test.

- Proxy mode handles TCP connections; it does not provide UDP/QUIC support.
- A blocked destination IP cannot be reached through this local proxy without a reachable alternative address or external route.
- `disorder` relies on retransmission and can add delay or fail on some paths.
- `seqovl` and UDP fake packets are not implemented in the proxy engine; packet mode provides related capabilities.
- Windows builds do not support the `oob` or raw fake-packet strategies; packet mode is Linux-only.
- A systemd service, PAC configuration, and GUI are not included.

## Project layout

| Path | Purpose |
| --- | --- |
| `main.go`, `config.go`, `daemon.go` | CLI, configuration, and process management |
| `proxy.go`, `socks.go` | HTTP and SOCKS5 proxy listeners |
| `desync.go`, `rawfake.go`, `platform_*.go` | Strategy parsing and platform-specific packet operations |
| `doh.go` | DNS-over-HTTPS resolver and host overrides |
| `learn.go`, `probe.go` | Per-host strategy learning and connectivity probes |
| `packet.go`, `upstream/` | Packet mode and its engine |
| `.github/workflows/build.yml` | Automated checks and builds |

The GitHub Actions workflow runs formatting checks, `go vet`, and `go test`, and builds binaries for Linux amd64/arm64, Windows amd64, and macOS arm64. Version tags trigger release artifacts.

## Docker

Build and start the local proxies with Docker Compose:

```bash
docker compose up -d --build
docker compose ps
curl --proxy http://127.0.0.1:8844 https://example.com/
docker compose logs -f
docker compose down
```

The image includes the proxy and packet engine. Compose publishes HTTP and SOCKS5 on host loopback only, drops capabilities, runs as UID 10001, and keeps configuration and learned data in the `nulldpi-data` volume. `docker compose down` retains the volume; `docker compose down -v` removes it. The health check verifies that both local proxy ports accept TCP connections; it does not test an external destination.

Set `NULLDPI_STRATEGY`, `NULLDPI_HOSTS`, `NULLDPI_HTTP_PORT`, `NULLDPI_SOCKS_PORT`, and `NULLDPI_PUBLISH_IP` in the shell or Compose environment to customize the default service. The port variables change host ports, not the ports inside the container. Publishing on a non-loopback address exposes an HTTP proxy without authentication; restrict access to trusted clients. To customize all proxy CLI options, override `command` in a Compose override file. For example:

```yaml
services:
  nulldpi:
    command: ["serve", "--bind", "0.0.0.0", "--strategy", "oob:+sni", "--hosts", "api.tensorgrid.space=104.21.31.104", "--timeout", "15"]
```

Keep the internal ports at 8844 and 8845 unless you also update `ports` and the health check. SOCKS credentials supplied on the command line can be visible to container administrators; HTTP CONNECT has no authentication. Run CLI commands in the running container with `docker compose exec nulldpi nulldpi strategies`, `test`, or `learn`. Restart the container after learning to apply new strategies. Compose's default command explicitly sets its strategy and host mappings, so change its environment or command to change those settings.

The `fake` strategy requires raw socket access. Add `NET_RAW` to `cap_add` in an override when using it; depending on the runtime, you may also need `user: "0:0"` for the process to retain that capability. The default service deliberately drops all capabilities.

Packet mode is a separate, explicit operation. On a Linux host, host networking shares the host network namespace and packet mode installs nftables rules affecting host traffic. Use only after reviewing the dry run, existing rules, and the impact on other services. For example, using an isolated test machine:

```bash
docker run --rm --user 0 --network host --cap-add NET_ADMIN --cap-add NET_RAW nulldpi:local start --mode packet --dry-run
docker run --rm --name nulldpi-packet --user 0 --network host --cap-add NET_ADMIN --cap-add NET_RAW nulldpi:local packet --strategy multisplit
# From another terminal:
docker stop nulldpi-packet
```

Packet mode requires NFQUEUE and appropriate kernel modules on the Linux host. Its network namespace determines which traffic it can see; an ordinary bridge container does not intercept host traffic. The entrypoint stops the engine and removes its nftables table on normal termination. An unclean termination such as SIGKILL or a host crash can leave rules behind; inspect `nft list table inet nulldpi` and remove the table manually if needed. The existing packet-mode implementation also attempts a conntrack sysctl change, which may affect the host when host networking is used. Packet recipes are limited to the presets implemented by the application; custom engines and Lua scripts can be mounted and selected with `NULLDPI_ENGINE` and `NULLDPI_LUA_INIT`.

To roll back, stop the container with `docker compose down` and return to the previous image or configuration. Verify that its published ports are closed. For packet mode, also verify that the `inet nulldpi` table has been removed.

## License and attribution

This fork is distributed under the [MIT License](LICENSE). It is based on
[NullDPI](https://github.com/FossilizedProgrammer/nulldpi) by FossilizedProgrammer.
The bundled packet engine in `upstream/` has its own MIT copyright notice and
license, retained in [upstream/docs/LICENSE.txt](upstream/docs/LICENSE.txt).
