# Configuration

One JSON file. [config.example.json](../config.example.json) lists every setting with its
default or a sensible value. Only `upstreams` is required: anything left out keeps a safe
default, and unknown keys are refused, so a typo does not go unnoticed. Relative paths start at
the folder of the config file.

Changes apply on `SIGHUP`. `listen` (except `trustedProxies`), `tls`, `logging` (except
`redactParams`), `panel.enabled` and `timeouts` (except `readBodyMs`) are read at startup only.

| Section | Setting | |
|---|---|---|
| `listen` | `http`, `https` | Addresses for traffic. Empty turns one off. |
| | `panel` | Address of the console. Keep it on loopback. |
| | `trustedProxies` | Addresses or CIDRs whose `X-Forwarded-For` is believed. |
| | `healthPath` | A path that answers `ok` on the traffic ports, for load balancers. Off when empty. |
| `tls` | `mode` | `off`, `manual` or `acme`. |
| | `certFile`, `keyFile` | For `manual`. Re-read on reload. |
| | `redirectHttp` | Answer plain HTTP with a redirect. |
| | `acmeEmail`, `acmeStaging`, `acmeCacheDir` | For `acme`. |
| | `acmeDirectory` | Another ACME CA, such as a private one. |
| `timeouts` | `readHeaderMs`, `readBodyMs`, `idleMs`, `upstreamHeaderMs` | |
| `upstreams[]` | `host` | The name clients use, without a port. |
| | `target` or `targets` | One backend, or several for round robin. |
| | `waf` | `block`, `detect` or `off`. Empty follows `waf.mode`. |
| | `bypass` | Skip the WAF for this host. |
| `admission` | `maxConcurrent`, `queueSize`, `queueTimeoutMs` | |
| `breaker` | `enabled`, `errorThreshold`, `minRequests` | Open a circuit when this share of recent requests fails. Connection errors, timeouts and 502, 503 and 504 count. A 500 does not. |
| | `windowSize`, `windowMs` | What counts as recent: this many requests, no older than this. |
| | `cooldownMs` | How long a circuit stays open before a probe. |
| `waf` | `mode` | `block`, `detect` or `off`. |
| | `paranoiaLevel`, `anomalyThreshold`, `outboundAnomalyThreshold` | See [TUNING.md](TUNING.md). |
| | `allowedMethods` | Empty means the CRS default: GET, HEAD, POST, OPTIONS. |
| | `allowedContentTypes` | Types accepted besides forms, uploads, XML, JSON and the common `+json` formats. Their bodies are still inspected. |
| | `inspectBody` | Inspect request bodies. |
| | `maxBodyBytes` | Largest body, uploaded files included. |
| | `maxTextBytes` | Largest amount of text, uploaded files not included. |
| | `maxBufferBytes` | Memory for all request bodies together. When it is used up, further bodies get a 503. |
| | `bodyLimitAction` | `reject` with a 413, or `partial`: inspect up to the limit and forward everything. |
| | `inspectResponse`, `inspectResponseBody`, `maxResponseBodyBytes` | |
| | `exclusionsPath`, `customRulesPath` | Rule files loaded before and after the CRS. |
| | `failOpen` | Forward uninspected when the engine itself fails. |
| | `autoBypassOnPanics` | Open the bridge after this many engine panics. 0 is never. |
| `logging` | `sink` | `disk`, `s3`, `both`, `stdout` or `none`. |
| | `diskPath`, `rotateMB`, `maxFiles` | At most `rotateMB` x (`maxFiles` + 1) on disk, 300 MB by default. 0 removes a limit. |
| | `flushIntervalMs`, `bufferSize` | When the buffer is full, records are dropped and counted. Traffic never waits. |
| | `redactParams` | More query parameters whose values are not logged. |
| | `s3` | `bucket`, `region`, `prefix`, `endpoint`, `accessKeyId`, `secretAccessKey`, `batchSize`, `flushIntervalMs`. Without a key, the AWS default credentials are used. |
| `panel` | `enabled`, `user` | |
| | `pass` | `env:NAME` or `file:/path`, at least 12 characters. The same form applies to `s3.secretAccessKey`. |
