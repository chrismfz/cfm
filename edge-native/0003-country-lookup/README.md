# 0003: the edge's own country lookup

`original/` holds, verbatim at commit
`3932906a7dc70480b523ddd3531bdd3e90fdccf8` (the last `main` that ran them): `git show 3932906a:<path>`.

| File | From |
|---|---|
| `cfm_geo.lua` | `configs/lua/cfm_geo.lua`, the whole module |
| `cfm.lua.part` | `configs/lua/cfm.lua`: its geo section (`geo_country`, `geo_country_cached`) |
| `cfm_native.lua` | `configs/lua/cfm_native.lua`: with `alone()`, `geo_compare()` and the comparison's counters |
| `cfm_purge.lua` | `configs/lua/cfm_purge.lua`: the delete of `geo\|<ip>` |
| `cfm_stats.lua` | `configs/lua/cfm_stats.lua`: `geocache_stats` |
| `tests/` | `scripts/tests/cfm_geo_{cache_dict,retry,schema}_test.lua`, whole, and `cfm_native_test.lua` as it was |

Only `cfm_geo.lua` and its three tests left the repo whole. The other files live
on and go on changing: take their geo lines from here, never the files.

## What it did

It gave the access phase the country of the client's address:

- **`cfm_geo.lua`** opened the country database (GeoLite2-City or IPLocate's)
  once per worker through `lua-resty-maxminddb` (FFI to libmaxminddb, an mmap),
  tried again after a failure with a cooldown, and answered `country(ip)`: the
  ISO code or `""`, and whether the lookup completed.
- **`cfm.lua`** `geo_country_cached` kept each completed answer 90 s in
  `lua_shared_dict cfm_geocache 16m`. The WAF's excludes by country, the client
  denies and the decision request (`country=`) read it.
- It never knew an ASN.

Behind cfm-edge's table (from 2026-12-24) it was compared with it, then the
fallback, then not loaded at all (`$cfm_geo_alone`, `cfm edge geo alone on`).

## Why it moved

- **One reader of the databases, not two.** The daemon reads both formats and
  makes one table; the Lua had its own reader of the same files, which for a
  long time could not read IPLocate's.
- **Stability.** An mmap per worker that LuaJIT does not release (13 GB of maps
  on virgo, 2026-05), and that a worker can die on when the file is cut short.
- **The ASN**, which the edge did not have, and a country known before the WAF.
- **It follows an update** in seconds; a Lua worker kept its file until a reload.

Speed was not the reason (measured in cfm-edge `NATIVE-GEO.md`).

## Where it lives now

- cfm-edge's `ngx_cfm` module: `cfm_geo_table`, `$cfm_geo_cc`, `$cfm_asn`,
  `cfm_native_status_v1`. Design, stages and measurements: cfm-edge
  `NATIVE-GEO.md`.
- The daemon makes the table: `internal/edgegeo`, `/var/lib/cfm/edge-geo.bin`.
- The switch: `/etc/cfm-edge/cfm-geo.conf`, written by `cfm edge geo default`
  (the package deploy) and `cfm edge geo on`.
- The Lua reads it through `configs/lua/cfm_native.lua`; `edge_health` check N
  (`native-geo`) watches it.

## Behaviour kept and changed

**Kept:** `""` is both "no record" and "not known here", and the daemon looks
the address up for it. Both database formats. A `/64` has one answer in the
table by design (none of MaxMind's files divides one).

**Changed:**
- **Nothing at the edge stands behind the table.** With no table loaded, or
  `cfm edge geo off` / `native off`, the country is the daemon's: a WAF exclude
  by country does not match, and a country deny is only the daemon's.
- **With `[webdetector] ENRICH = 0` and no table nobody knows the country.**
- **The country is not compared live** any more; the ASN is (`edge_health` N),
  and `cfm edge geo check` compares both with the databases.
- `lua-stats` has no `geocache`, `native-stats` no `geo_compare` / `lua_geo`, a
  force unblock no `geo` count.

Measured before it went: compared at all 8 nodes on 2026-12-25 without a
difference between databases of one date, then `alone on` at all 8 from that
evening (4.5 million countries from the table in the 10 hours after the
deploy of 2026-12-26, none left to the daemon). In that time the ASN database
changed on five nodes (2026-12-25 23:23 to 2026-12-26 02:21): no difference.

## Rollback

**First choice: install the previous CFM package**, any build of the commit
above or before. There, `cfm edge geo
alone off` puts its Lua behind the table and `cfm edge geo native off` makes it
decide. One of them is needed on a node whose `/etc/cfm-edge/cfm-geo.conf` has
the `$cfm_geo_alone` line (every node that had `alone on` before this release:
nothing rewrites the file); a drop-in this release wrote has none, and that CFM
loads its Lua by itself.
It needs a cfm-edge that still ships `lua-resty-maxminddb` and requires
libmaxminddb, older than 1.31.11-20261226.115912 (the first without them, on all
8 nodes since 2026-12-26): check for
`/usr/share/cfm-edge/lualib/resty/maxminddb.lua` first. Without
it the old Lua answers `""` and the daemon looks the country up.

**To bring the Lua back in a new release:**

1. **The module:** `original/cfm_geo.lua` to `configs/lua/`. Add it to
   `CFM_LUA_MANIFEST` (`scripts/install-edge.sh`) and to
   `edgePackagedLuaModules` (`internal/apiserver/edge_health_reload.go`).
2. **`cfm.lua`:** the section of `original/cfm.lua.part` in place of
   `geo_country`, and `geo_country_cached(ip)` at its callers.
   `cfm_native.lua`: the whole of `original/cfm_native.lua`, if the live one has
   not moved on. Else its parts: `alone()`, `geo_compare()`, `count`,
   `say_differs`, `compared()`; `cc` and `gen` in `table_now`; the `check` answer
   of `country()`; `alone`, `lua`, `lua_at` in `decides()`; `geo_compare` and
   `lua_geo` in `stats()`.
3. **The configuration:** `lua_shared_dict cfm_geocache  16m;` next to
   `cfm_decisions`. Without it the lookup runs uncached.
4. **The native side:** `cfm edge geo native off` makes the Lua the one that
   decides.
5. **The library:** `lua-resty-maxminddb` (its pin, its patch) and libmaxminddb
   back in cfm-edge, which dropped them in 1.31.11-20261226.115912.
6. **The Go readers** (`git log -p --` on each): `internal/edgenative` (`Compare`,
   `LuaGeo`, `GeoAlone`, `Decides`' `Alone`, `Lua`, `LuaAt`),
   `internal/edgecli/geo.go` (`alone on|off`; `geoTableReady`, without which
   `default` turns the table on where only the Lua has an answer yet),
   `edge_health_native_geo.go`, the `geo` plane in `nginx_bridge_purge.go`,
   `geocache_stats` in `cfm_stats.lua`, the delete in `cfm_purge.lua`, and
   `clientExcludeNote`, which now warns for a country too.
7. **The tests:** `original/tests/` to `scripts/tests/`.
8. **After the reload:** `cfm edge check`, `native-geo`; `lua_geo` in
   `/cfm-admin/native-stats` names the file each worker opened.

## Tests

- **cfm-edge:** `modules/cfm_geo` (cargo tests, fuzz), `tests/t/cfm_geo.t`.
- **CFM:** `internal/edgegeo` (the table against its databases, both formats),
  `internal/edgenative`, `scripts/tests/cfm_native_test.lua`,
  `edge_health_native_geo_test.go`, `geo_edge_test.go`.
- **Removed with the Lua:** `original/tests/`.
