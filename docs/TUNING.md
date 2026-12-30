# Tuning

The CRS gives each match a score. A request is blocked when its total reaches
`anomalyThreshold`. One critical match is worth 5, which is also the default threshold, so
one clear match is enough.

## Start in detect mode

`detect` logs what would have been blocked and lets it through. Leave it on until you have
seen your normal traffic, including the monthly report and the bulk import.

List the rules that fire most:

```sh
jq -r 'select(.action == "detect") | .rules[]? | "\(.id) \(.msg)"' events.jsonl | sort | uniq -c | sort -rn
```

Then see where one of them fires:

```sh
jq -r 'select(any(.rules[]?; .id == 942100)) | "\(.method) \(.host)\(.path)"' events.jsonl | sort | uniq -c | sort -rn
```

A rule that fires on one path of your application, for many ordinary users, is a false
positive. A rule that fires on many paths for one client is a scanner.

## Write a narrow exclusion

Exclusions go into the file at `exclusionsPath`. It loads before the CRS, so it can switch a
rule off in time. From best to worst:

1. **One parameter on one path**, for one kind of attack. A CMS field that holds HTML:

   ```
   SecRule REQUEST_FILENAME "@streq /articles/save" \
       "id:100001,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:body"
   ```

2. **One rule on one path:**

   ```
   SecRule REQUEST_FILENAME "@beginsWith /webhooks/github" \
       "id:100002,phase:1,pass,nolog,t:none,ctl:ruleRemoveById=942100"
   ```

3. **A higher threshold.** This weakens every rule on every path. Avoid it.

Reload, send the request again, and check the log. A file with a mistake in it is refused and
the running rules stay active.

Then switch to `block`. You can do it one host at a time with `waf` on each upstream.

## What is blocked out of the box

These are harmless in many applications and blocked by the default rules. The first group needs a
decision from you, because GoWAF cannot know what your application accepts.

| Request | Rule | What to do |
|---|---|---|
| `text/plain`, `application/graphql`, `application/x-ndjson`, images or files sent as the raw body | 920420 | add the type to `allowedContentTypes` |
| gRPC | 920420, 920270 | set `waf` to `off` for that host |
| Compressed request bodies, `X-HTTP-Method-Override` | 920450 | exclude 920450 on the path. A compressed body is not inspected |
| Paths that end in `.log`, `.sql`, `.bak` and similar | 920440 | exclude 920440 on the path |

The second group contains text that looks like an attack. `rules/exclusions.conf` has a tested
example for most of them.

| Request | Rule |
|---|---|
| Passwords such as `x'--;#$(9)` | 932130 |
| HTML from a rich text editor | 941xxx |
| GraphQL queries | 942190 |
| Text with shell or SQL code in it, such as Markdown | 932xxx |
| A return URL with an IP address, `?next=http://10.0.0.5/` | 931100 |

`rules/custom.conf` also blocks requests without a `User-Agent`. Remove rules 150002 and 150003 if
your own scripts do not send one.

## Raise the paranoia level

Level 2 blocks noticeably more and needs real tuning: in the
[benchmark](../README.md#measured) it stopped 38% of harmless texts, against 9% at level 1. Set
`paranoiaLevel` to 2 with `mode` back on `detect`, and go through the steps above again.

## Block more

Rules of your own go into the file at `customRulesPath`, which loads after the CRS.
`rules/custom.conf` has examples. Match paths with `REQUEST_FILENAME` and the transformations
shown there. A plain prefix match on the URL is easy to get around with `//admin` or `/ADMIN`.

## Responses

`inspectResponse` checks response headers. `inspectResponseBody` also looks for database
errors, stack traces and source code in text, HTML, XML and JSON pages. It cut throughput by
about 40% in tests with 4 KB pages, and responses are held back until they are checked, up to
`maxResponseBodyBytes`. Event streams and downloads are not affected.

## Speed

Coraza has a filter that skips a regular expression when the input cannot match it. Turn it
on with this line at the top of the exclusions file:

```
SecRxPreFilter On
```

It gave about 40% more throughput and decided all 1,632 benchmark requests (levels 1 and 2)
the same way as without it. It is off by default because Coraza calls it experimental, and a
missed attack would not be noticed.
