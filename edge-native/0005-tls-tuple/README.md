# 0005: the `tls_fp` tuple, fields 1 to 7

`original/` holds, verbatim at commit
`083533bc` (a `main` that still ran them): `git show 083533bc:<path>`.

| File | From |
|---|---|
| `cfm_tlsfp.lua` | `configs/lua/cfm_tlsfp.lua`: with `clean`, `cut_to`, `compare` and the `value()` that built the tuple |
| `cfm_native.lua` | `configs/lua/cfm_native.lua`: with the comparison (`tuple_count`, `tuple_tell`) |
| `tests/` | `scripts/tests/cfm_tlsfp_test.lua` and `cfm_native_test.lua` as they were |

Both modules live on and go on changing: take their tuple lines from here, never
the files.

## What it did

On every TLS request that reached the fingerprint policies (`cfm.lua` Step 0c, the
panel's logins), a WAF hit's push and `/__cfm_verify`, `value()` read nginx's
`$ssl_protocol`, `$ssl_ciphers`, `$ssl_curves`, `$ssl_alpn_protocol`,
`$server_protocol` and `$ssl_session_reused`, dropped every character nginx does
not render there, cut each list at 1024 bytes and the two together so that the
whole stayed within 2048 (whole entries, then `TRUNC`), and joined them:

    1|TLSv1.3|<ciphers>|<curves>|h2|HTTP/2.0|.

The daemon hashes fields 1 to 5 into the `tls_fp` id (`internal/tlsfp`). It names
every fingerprint in cfm-web and every armed policy. The group challenge, the
solver-farm detector and two of the Continue asks (the group's, the networks') use
it too.

## Why it moved

Less Lua on every request, and the handshake read once per connection. Speed was
not the reason: `value()` took about 30 µs on a 2.1 GHz Xeon, the edge's
variable under 1 µs, on ~338 TLS requests a second for the whole fleet.

## Where it lives now

- cfm-edge: `modules/cfm_fp/src/tls.rs` (the rules), `modules/ngx_cfm/src/fp.rs`
  (`$cfm_tls_tuple`), in every build since 1.31.11-20261227.040654, on by default
  (`cfm_fp`). Design and measurements: its `NATIVE-FP.md`.
- CFM reads it in one place: `cfm_tlsfp.value()`, which still asks about the
  trusted proxy first and adds fields 8 to 12. `cfm_fppolicy.lua` did not change.
- `edge_health` check P (`native-fp`) counts the TLS requests with one and
  without.

## Behaviour kept and changed

**Kept:** the tuple, byte for byte, so every id and every armed policy; none
behind a trusted proxy or on plain HTTP; a client's own `X-CFM-TLS` always
cleared.

**Changed:**
- **Nothing stands behind the edge's.** On an older cfm-edge, or with `cfm_fp
  off;`, there is no `tls_fp`: no policy on a fingerprint acts, a `deny`
  included, and the group challenge, the solver-farm detector and the ask by
  networks stop. The group ask goes on with an empty fingerprint in its key, so on
  wider groups. `native-fp` is a
  warning then (it was `ok` for both).
- **They are not compared live** any more.

Before it went: 1,003,671 made-up handshakes through both, none differing. The live gate (0 differ over 1,000,000 readings on the fleet and 20,000
on each node, the panel ports among them) and its totals are in
cfm-edge `NATIVE-FP.md`, F5.

## Rollback

**First choice: install the previous CFM package**, any build of the commit above
or before. It builds the tuple again, on any cfm-edge.

**To bring the Lua back in a new release:**

1. **The tuple:** from `original/cfm_tlsfp.lua`, `VERSION`, `TRUNC_MARK`, `cut_to`, `clean` and
   the whole of `value()`, in place of the live `value()` and `count`. Leave out its
   two `compare(…)` lines unless you take step 2.
2. **The comparison**, if wanted: `compare` there, and `tuple_tell`,
   `tuple_count` and the tuple's keys of `fp_stats` from `original/cfm_native.lua`.
   The Go side: `git show 083533bc:internal/edgenative/edgenative.go` (`Tuple`)
   and `…:internal/apiserver/edge_health_native_fp.go`, which also says `ok` again
   to an edge without fingerprints. (Without this step the live check says `unknown`:
   nothing counts.) cfm-edge's `tests/cfm-conf.sh` reads
   `fp_seen.tuple`: keep its count, or change it there.
3. **The tests:** the tuple parts of `original/tests/`, merged into the live files.
4. **After the reload:** `cfm edge check`, `native-fp`.

## Tests

- **cfm-edge:** `modules/cfm_fp/tests/tls.rs` (the rules; random handshakes through
  the crate and through a frozen copy of this Lua), `make fuzz-fp`,
  `tests/t/cfm_tls_tuple.t` (real handshakes against the same copy),
  `tests/cfm-conf.sh` (CFM's own config, web and panel).
- **CFM:** `cfm_tlsfp_test.lua` (the proxy check, fields 8 to 12, the header),
  `cfm_native_test.lua` (the counts), `edge_health_native_fp_test.go`.
