# Deployment

- [Linux with systemd](#linux-with-systemd)
- [Containers](#containers)
- [TLS](#tls)
- [Behind a load balancer or CDN](#behind-a-load-balancer-or-cdn)
- [The console](#the-console)
- [Logs](#logs)
- [Sizing](#sizing)
- [Before you go live](#before-you-go-live)

## Linux with systemd

Unpack an archive from the [releases](https://github.com/dboudreau00/GoWAF/releases), or
build with `./build.sh`. Then, from that folder:

```sh
sudo useradd --system --home-dir /var/lib/gowaf --shell /usr/sbin/nologin gowaf
sudo install -m 0755 bin/gowafyourself /usr/local/bin/

sudo install -d -o gowaf -g gowaf -m 0750 /etc/gowaf /etc/gowaf/rules
sudo install -o gowaf -g gowaf -m 0640 deploy/config.production.json /etc/gowaf/config.json
sudo install -o gowaf -g gowaf -m 0640 rules/*.conf /etc/gowaf/rules/

printf 'GOWAF_PANEL_PASS=%s\n' "$(openssl rand -hex 16)" | sudo install -m 0600 /dev/stdin /etc/gowaf.env
sudo install -m 0644 deploy/gowafyourself.service /etc/systemd/system/
```

Set your hosts, backends and e-mail address in `/etc/gowaf/config.json`, then:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now gowafyourself
```

The unit validates the config before each start, runs without root, and can write only to
`/etc/gowaf`, `/var/lib/gowaf` and `/var/log/gowaf`. It needs write access to `/etc/gowaf`
because the console saves its changes there.

| Task | Command |
|---|---|
| Apply an edited config or rule file | `sudo systemctl reload gowafyourself` |
| See whether a reload was accepted | `journalctl -u gowafyourself -n 20` |
| Upgrade | replace the binary, then `sudo systemctl restart gowafyourself` |

A restart gives requests in flight 20 seconds to finish.

## Containers

```sh
docker build --pull -t gowafyourself .
```

`--pull` picks up the latest patch release of Go. Rebuild when one comes out: the standard
library is part of the binary.

The image has no shell and runs as UID 65532. Keep `/etc/gowaf` in a volume that this user
can write to, or changes made in the console are refused:

```sh
docker volume create gowaf-config
docker run --rm --user 0 -v gowaf-config:/etc/gowaf -v "$PWD:/src:ro" busybox sh -c \
  'cp /src/deploy/config.production.json /etc/gowaf/config.json &&
   mkdir -p /etc/gowaf/rules && cp /src/rules/*.conf /etc/gowaf/rules/ &&
   chown -R 65532:65532 /etc/gowaf'

docker run -d --name gowaf --restart unless-stopped \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  --memory 512m -e GOMEMLIMIT=400MiB -e GOWAF_PANEL_PASS \
  -p 80:80 -p 443:443 -p 127.0.0.1:9000:9000 \
  -v gowaf-config:/etc/gowaf -v gowaf-state:/var/lib/gowaf -v gowaf-log:/var/log/gowaf \
  gowafyourself
```

Inside a container, set `listen.panel` to `:9000`. Publishing it as `127.0.0.1:9000:9000`
is what keeps it private. `/tmp` has to be writable, because the rule engine unpacks
uploads there while it checks them.

Reload with `docker kill --signal HUP gowaf`. The image has a health check built in. On
other orchestrators, use `GET /healthz` on the console port, which needs no login.

## TLS

**Automatic (`mode: acme`).** Point DNS for each upstream host at the proxy and leave ports 80
and 443 reachable. Start with `acmeStaging: true`, which issues untrusted certificates without
touching the Let's Encrypt rate limits, and switch it off once that works. A host without
working DNS does not hold up the others. Keep `acmeCacheDir` on persistent storage.

**Your own certificate (`mode: manual`).** Set `certFile` and `keyFile`. After a renewal,
reload to pick up the new files.

With `redirectHttp: true`, port 80 answers with a redirect to `https://` on the standard port.

## Behind a load balancer or CDN

List the addresses it connects from:

```json
"trustedProxies": ["10.0.0.0/8"]
```

Without this, every request appears to come from the load balancer. With it, the client
address is read from `X-Forwarded-For`, starting at the end that your own proxies write.
List only addresses you control: anyone on the list can claim to be any client.

**Health checks.** Load balancers usually check by IP address, which matches no upstream host
and would get a 502. Set `listen.healthPath` to something like `/lb-health` and point the check
there. It answers without a login, a log record or a rule.

Backends receive `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-Ip` and
`X-Request-Id`. Values a client sends for these are removed.

**Keep-alive.** GoWAF reuses idle connections to a backend for up to 90 seconds. Give backends a
longer keep-alive timeout (Node.js closes after 5 seconds by default). Otherwise a POST can now
and then reach a connection that is just closing, and get a 502.

**Close the back door.** A WAF only helps if the backends cannot be reached around it.
Restrict them with a firewall rule or a private network.

## The console

It listens on loopback and has no TLS of its own. Reach it over SSH:

```sh
ssh -L 9000:127.0.0.1:9000 your-server
```

Changes are written to the service log with the user and address. After ten failed logins, an
address is locked out for five minutes.

## Logs

Records go to `/var/log/gowaf/events.jsonl`, at about 400 bytes per request. They are rotated at
`rotateMB`, and the newest `maxFiles` are kept: 300 MB in all by default. External tools such as
logrotate work too. When the disk is full, traffic continues and the lost records are counted. The fields that matter most:

| Field | |
|---|---|
| `requestId` | the reference on the block page, also sent to the backend as `X-Request-Id` |
| `action` | `allow`, `block`, `detect`, `queue_rejected`, `no_route`, `upstream_error`, `waf_error`, `client_closed` |
| `rules` | every rule that matched, also on requests that were allowed |
| `ruleId`, `ruleMsg` | what decided. `949110` is the CRS total score, so look at `rules` for the cause |
| `error` | why a backend or the engine failed |

Values of parameters such as `password` and `token` are replaced in the logged query. Add your
own with `redactParams`. Request bodies, cookies and headers other than `User-Agent` are never
logged. Paths are, so treat the log as confidential if yours contain personal data.

Find a request by its reference:

```sh
sudo grep FVSN3BXJPBIH7UT7G7H3ZU3T77 /var/log/gowaf/events.jsonl | jq
```

## Sizing

- **CPU is the limit.** Count on roughly 250 requests per second per core for short
  requests, and test with your own traffic.
- **Memory.** About 70 MB when idle. Request bodies add up to 1.6 times `maxBufferBytes`, so the
  defaults fit in 512 MB. Set `GOMEMLIMIT` to about 80% of what the container may use.
- **Large uploads** are held in memory while they are checked. For files of 40 MB, raise
  `maxBodyBytes` and plan for about 180 MB per upload, or set `waf` to `off` on a separate host
  that only takes uploads.
- **Limits.** The defaults allow 1 MiB per body and 128 KiB of text. Raising `maxTextBytes` costs about 0.8 s of CPU per 128 KiB.
- **More than one instance** works without coordination. The effective concurrency limit is
  then `maxConcurrent` times the number of instances.

## Before you go live

1. `gowafyourself -config config.json -check` passes.
2. The WAF starts in `detect`, as in `deploy/config.production.json`, and runs for a week or
   through a full business cycle.
3. False positives have exclusions ([TUNING.md](TUNING.md)).
4. Backends refuse connections that do not come from the proxy.
5. `trustedProxies` matches what is really in front, or is empty.
6. The console cannot be reached from the internet, and the load balancer uses `healthPath`.
7. `acmeStaging` is `false`.
8. Something watches `/healthz` and the `block` and `upstream_error` counts in the log.
9. You have tried the bridge, the switch that takes the WAF out of the path, before you need it.
10. The mode is set to `block`.
