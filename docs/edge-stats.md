# What the edge does right now (edge stats)

One look that says whether a node is under attack or loaded, and by what, as Apache's `server-status` did. Asked for by the operator, 2027-01-01.

| For | Where |
|---|---|
| people | cfm-admin → **Live** (`/cfm-admin/live/`), renewed every 5 s |
| programs | `GET /api/v1/system/edge-stats?window=5m..24h&points=1..180` (admin only) |
| an assistant | the MCP tool `edge_stats` |

`edge_health` answers another question: is something **broken**. Nothing here decides or blocks anything.

## Where the numbers come from

- **Requests, answers, the challenge:** the line the daemon has of every request (`webdetector/edge_stats.go`, `edgeStatsLine`). No cost at the edge.
- **Connections, TLS that asked nothing, workers, requests being answered:** cfm-edge itself (`cfm_stats`, its `NATIVE-STATUS.md`), asked at
  `/cfm-admin/edge-stats` every 10 s. On an older cfm-edge these are absent, and the page says so.
- **The daemon:** how many questions the edge asks it, how long an answer takes, how many it had at once, its CPU and memory; `shed` is how many questions it
  let pass unchecked, for it had too many.
- **CPU of the edge:** its workers' time, from `/proc`. 100 % is one core.

A point is kept every 10 s for 24 hours, in memory (about 3 MB): a restart of the daemon begins anew.

## Reading it under attack

| You see | It is likely |
|---|---|
| requests a second many times the usual, mostly **challenge** or **blocked** | a flood that CFM holds: the sites do not feel it |
| the same, mostly **the sites** | one that gets through: see who in Traffic, then challenge the site |
| connections many times the usual, requests not | connections held open: look at *TLS that asked nothing* and at `reading` |
| requests as usual, *being answered now* long, all waiting for **the site** | no attack: that site (PHP, its database) is slow |
| the daemon's ms an answer up, or anything unchecked | the daemon is the bottleneck |
| a worker held up for hundreds of ms | something blocks the edge itself: every visitor waits |

`signs` says in words what is out of the ordinary in the last minute:

- requests (from 20 a second) or connections (from 500) at four times the median of the kept samples, once there is an hour of them;
- 10 % or more 5xx, from 2 requests a second; a worker at 70 % of its connections (90 %: critical), or held up for 500 ms;
- the daemon slower than 50 ms at a decision, or letting questions pass unchecked (critical);
- an address with 500 TLS connections that asked nothing, ten times those that did;
- the edge served at least twice the requests that the daemon has lines of: then the numbers made of lines are too low.

Without a sample of the last minute the state is `unknown`, never `ok`.

`doing` says what each request waits for: `reading` its own body, `edge` CFM's Lua or this daemon, `origin` the site, `sending` the answer has begun. The 60 oldest are
told, of at most 40 a worker; one still held by a worker from before a reload is among them.

## TLS that asked nothing

A finished handshake with no request on it costs the server more than the client. But browsers open such connections ahead of a click, and a proxy (marked
`proxy`: Cloudflare, or loopback) keeps some for many visitors. It is **only counted**. Whether to ban for it is decided once the nodes' own numbers
show what a visitor does. The count by client is of the last five to ten minutes. HTTP/3 is not in it.

## Without Lua

`native` are the requests cfm-edge took to their end itself, `lua` those that CFM's Lua had, and `lua_why` the reasons cfm-edge gave for leaving one to it (since the edge's start; only on hosts with `cfm_middle` on). Static files
are in neither: no Lua is on their way. This is the measure of the move to Rust.
