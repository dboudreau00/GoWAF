# GoWAFyourself

[![CI](https://github.com/dboudreau00/GoWAF/actions/workflows/ci.yml/badge.svg)](https://github.com/dboudreau00/GoWAF/actions/workflows/ci.yml)

A Web Application Firewall that runs as a reverse proxy. One static Go binary inspects
traffic with the [OWASP Core Rule Set](https://coreruleset.org/), balances load across
healthy backends, sheds what it cannot carry, and is run from a live console.

![The console while a scanner is probing the site](docs/images/console-attack.png)

*Real capture, in front of OWASP Juice Shop during a scripted scan. One backend is down on
purpose, so its circuit is open.*

## Try it

```sh
export GOWAF_PANEL_PASS=choose-a-long-password
docker compose up --build --detach   # GoWAF in front of a shop that is vulnerable on purpose
sh deploy/demo/smoke.sh              # attacks it with the WAF bypassed, then inline
```

```
ok    200  SQL injection logs in as admin, bridge open
ok    200  SQL injection dumps the users table, bridge open
ok    403  the same login, WAF inline
ok    403  the same dump, WAF inline
```

Shop: <http://localhost:8080>. Console: <http://localhost:9000>, user `admin`.

## What it does

- **Inspection** of requests, and optionally responses, with [Coraza](https://coraza.io/) and
  the CRS built in. `block`, `detect` or `off`, globally or per host.
- **Admission control:** a concurrency limit and a bounded queue. Excess load gets a quick 503.
- **A circuit breaker per backend,** which probes a failed one until it recovers.
- **TLS** with your certificate, or automatic ones over ACME.
- **A decision log** with one JSON record per request, to disk, S3 or stdout: a reference ID,
  every rule that matched, and sensitive query values removed.
- **Safe reloads.** A change is checked and compiled first. If it is wrong, the running config
  and the file on disk stay as they were.

## Measured

**Detection.** [GoTestWAF](https://github.com/wallarm/gotestwaf) sends 675 attacks and 141
harmless texts that look a little like attacks.

| Paranoia level | Attacks blocked | without base64 payloads | Harmless texts passed |
|---|---|---|---|
| **1 (default)** | 328 of 675, 49% | 328 of 440, 75% | 128 of 141, **91%** |
| 2 | 376 of 675, 56% | 376 of 440, 85% | 88 of 141, 62% |

The CRS does not decode base64 at any level. Level 1 is the default because of the last column.

**Speed.** Four cores of a Core i7-14700F under WSL2, 4 KB pages: about 1,100 requests per second with
the WAF on, 13,500 with it off, 99 MB of memory at peak.

**Under attack.** Rules cost about 6 µs of CPU per byte of text, so a few large forms can
exhaust a Coraza-based WAF. GoWAF caps inspected text and gives large bodies at most half the
cores. Normal traffic while one client floods the proxy with 120 KB forms:

| | Requests per second | Median latency |
|---|---|---|
| first version, no safeguards | 30 | 314 ms |
| now | 680 | 11 ms |

## Security decisions

Each of these was wrong in the first version, and has a regression test now.

| Problem | What happens now |
|---|---|
| An attack followed by one malformed chunk was forwarded, because errors let requests through | A body that cannot be read in full is refused |
| Padding pushed an attack past the inspected part of the body | Oversized bodies get a 413 |
| Turning off body inspection also turned off the SQL injection rules for URLs | The CRS body phase always runs |
| A form on any website could switch the WAF off through the operator's saved login | The console refuses cross-origin requests |
| One client that kept hanging up could trip the breaker for everyone | Only the backend's own failures count |
| Stalled uploads held every slot forever | Uploads have a deadline |

An engine failure blocks the request unless `failOpen` is set, `X-Forwarded-For` is believed
only from `trustedProxies`, and passwords in the config file are refused in favor of
`env:NAME` or `file:/path`.

## The console

Each match shows every rule that contributed and the reference the client was given, so a
customer's report leads straight to the request.

![Recent matches with their rules and references](docs/images/matches.png)

Mode, bypass, capacity and inspection apply at once, without dropping a connection.

![Live controls](docs/images/controls.png)

<details>
<summary>More captures</summary>

![One tick per request: a scan shows up as a shape](docs/images/decisions.png)
![The console with normal traffic](docs/images/console.png)

</details>

## Run it

Needs Go 1.26 or newer. `go.mod` names the patched toolchain, which Go fetches by itself.

```sh
make build
cp config.example.json config.json   # set your host and backend
export GOWAF_PANEL_PASS=choose-a-long-password
make check && ./bin/gowafyourself -config config.json
```

- [Deployment](docs/DEPLOYMENT.md): systemd, containers, TLS, load balancers, go-live checklist
- [Tuning](docs/TUNING.md): from detect mode to blocking without false positives
- [Configuration](docs/CONFIGURATION.md): every setting
- [Security policy](SECURITY.md)

## Limits

A WAF is one layer: it stops known patterns and does not fix the application behind it. GoWAF
has no rate limiting, does not inspect WebSocket messages, keeps its state per instance, judges
backend health from real traffic only, and has a single console account.

## License

MIT
