# Panel DNAT (cPanel / WHM / Webmail / DirectAdmin)

`cfm dnat cpanel on` (alias: `cfm dnat panel on`) redirects the panel ports
to CFM's edge listeners, so the panel gets the same edge as the sites: the
exploit guard, the panel WAF and decision (block tier, enforce by default,
`PANEL_WAF_MODE` / `PANEL_DECISION_MODE`) and a challenge for un-cleared
browsers. It uses its own nft table, `inet cfm_panel_redirect`. The listener
ports need no `TCP_IN` entry: scoped `ct status dnat` rules admit the
translated traffic.

| Panel port | → CFM listener |
|---|---|
| cPanel / WHM / Webmail 2082-2096 | 12082-12096 |
| DirectAdmin 2222 | 12222 |

2222 is left out on a cPanel node without DirectAdmin (`/usr/local/cpanel` is there, `/usr/local/directadmin` is not): nothing listens behind it, and
only strangers tried it. In doubt it stays. The daemon adds or drops it at its next start; `cfm dnat cpanel on` does at once.

## Commands

```
cfm dnat cpanel status
cfm dnat cpanel on [--mode auto|chain-imunify|direct-cpsrvd|fallback] [--priority -101|-99]
cfm dnat cpanel off
cfm dnat cpanel bypass list | add <IP|CIDR> | remove <IP|CIDR>
```

`on` always enables the challenge (forced mode). The old
`--challenge …` / `challenge=` arguments and `cfm dnat cpanel challenge
on|off` are deprecated: accepted with a warning, ignored.

**Modes**

The mode sets the default priority and the label `on`, `status` and
`cfm edge` print;
nothing else reads it (the listeners and the upstream are the same in every
mode):

- `auto`: labelled `chain-imunify` when Imunify360 / WebShield mappings are
  found, else `direct-cpsrvd`; priority -101.
- `chain-imunify` / `direct-cpsrvd`: priority -101 (CFM first).
- `fallback`: priority -99 (Imunify first). Not a complete panel mitigation
  when Imunify already redirects the ports (`status` warns while it is on).

An unknown `--mode` is refused, nothing changed.

**Priority:** `-101` = CFM first (the default), `-99` = Imunify first.
`cfm dnat cpanel on --priority …` persists the choice, and the daemon reuses
it on restart and reboot (`PanelStartupPriority`: the saved value, else the
`NFT_PANEL_DNAT_PRIORITY` env var, else -101). `cfm.conf`'s
`NFT_DNAT_PRIORITY` is the WEB redirect's priority and does not touch the
panel chain.

**A bare `on` re-uses the last choice.** `on` saves the mode and the
priority it applied (`/var/lib/cfm/dnat_panel_mode`,
`/var/lib/cfm/dnat_panel_priority`), and an `on` with neither flag applies
them again, so `off` then `on` keeps a fallback / -99 setup (before, it went
back to auto / -101 and overwrote the saved priority). An explicit `--mode`
takes its own default priority again (`fallback` -99, else -101), and
`--priority` always wins (alone, it records the mode as `auto`). With nothing
saved, a bare `on` takes the daemon's default (`NFT_PANEL_DNAT_PRIORITY` when
set, else -101); a saved -99 without a saved mode (an older cfm) is labelled
`fallback`; a saved file that does not parse makes a bare `on` refuse,
nothing changed. `status`
prints the saved mode as `Enabled with mode:` (the mode is not visible in the
installed chain).

## When CFM is what does not work

Nobody is to be kept out of cPanel because of CFM (operator decision 2027-01-01; on the web's ports it is as it was):

- **The daemon does not answer.** The challenge's page is the daemon's, so a browser that has not solved one goes to the panel's own login instead of a 502, with
  a line in the edge's error log once a minute (`the daemon does not answer`). Known by the question at the front door that got no answer, or by either breaker being open; an answer that is an error
  (`http 500`) is an answer, and the challenge stays. So does a block. While the daemon is away its own count of failed logins is too: cPHulk, where it is on, does not need it.
- **Its decisions come, its challenge page does not** (another listener of the daemon's, 127.0.0.1:9098). The first browser is sent there, and where nobody even takes the connection (`@cfm_panel_no_challenge` in the
  listeners) it goes back to the front door, and it and all others have the login for the next 30 s, each time anew. Where it takes the connection and does not answer, or answers with an error, the browser gets that: a visitor might bring it about.
  The daemon says so each time it asks (`panel-front-door`, below).
- **The edge cannot read the daemon's secret.** No cookie could be good, so nobody is sent to the challenge.
- **The edge refuses or fails on a panel port.** The daemon asks once a minute, each port as a browser and one of them, in turn, as a program through to cPanel (`internal/dnat/panel_front_door.go`), and cPanel directly where the edge does not do. These requests (GET of `/` and of the challenge's page on a panel port, from
  127.0.0.1, by `cfm-panel-front-door/1`) are in no access log of the edge. It
  only reports: `[dnat:cpanel] front door:` in `cfm.log` at three failures in a row, and `cfm edge check`
  (`panel-front-door`), which also watches what real visitors get. Whether it may switch the panel DNAT off by itself is decided after two weeks of that.

**Who solved the challenge and has no good cookie** (the edge has an old secret of the daemon's, or the daemon has none) goes to the login too, for 10 minutes: cfm-edge remembers that this browser (address, port, host and User-Agent) solved this port's one
(`cfm_flow solved <port>;` in the listeners). The edge's error log says `came back without a good cookie`; `cfm edge check` (`native-panel`) warns when it is every one of them. A browser that keeps no cookie at all never solves a challenge, and has no use for cPanel's login, which keeps its session in one.

**Inside a session no WAF rule runs** (`/cpsess<digits>/…`; same decision): cpsrvd lets nobody in there who is not logged in (checked on 2083, 2087 and 2096 with no cookie and with a made-up one: its login page each time; the address has to be a session's as it was sent, too, and have no dot segments), and SQL in phpMyAdmin's
addresses or PHP in the file editor is what people do there. A fingerprint's `deny` still holds.

## Who decides: cfm-edge

What becomes of a request on these ports is cfm-edge's to say (`cfm_flow panel <port>` in the listeners; its `NATIVE-PANEL.md`). No Lua runs for it: CFM's `cfm_panel.lua` decided until 2027-01-02 (`edge-native/0029-panel-ports`). cPanel's address is in the listener itself
(`proxy_pass https://127.0.0.1:2083;`), and a step that fails or lacks something lets the request through to cPanel's own login. `cfm edge check` (`native-panel`) says what it did, and warns when something was missing. `PANEL_WAF_MODE` and its two siblings set what it does.

**If cfm-edge itself is in the way**, take a port out of it. Whoever comes there then goes straight to cPanel, without the WAF, a ban or the challenge, and `cfm edge check` warns for as long:

```bash
f=/etc/cfm-edge/cfm-panel.conf; touch $f; sed -i '/^[[:space:]]*12087[[:space:]]/d' $f; echo '12087 off;' >> $f; cfm-edge -t && systemctl reload cfm-edge
```

(The listener's port, not cPanel's, and once: a port that is there twice fails `-t`, and the edge would not start with it. If `-t` fails, take the line out.) Back: take the line out, and reload. The nodes have `12082 on;` and its five siblings there from the day cfm-edge took over; that is what is so without them,
and the file can go.

## Account transfers

WHM's transfer tool on another server fetches an account from this one's 2087 by `GET /acctxferrsync/…` (files) and `/acctxferdsync/…` (mail), and speaks rsync or dsync on that connection, both ways. `cfm_panel_tunnel.lua` carries the
bytes. cfm-edge can do it itself (`cfm_tunnel`, its `NATIVE-PANEL.md`), switched on by port:

```bash
echo 'cfm_tunnel https://127.0.0.1:2087;' > /etc/cfm-edge/cfm-tunnel-2087.conf && cfm-edge -t && systemctl reload cfm-edge
```

(2083 and 2096 the same way; 2082, 2086 and 2095 with `http://`.) Without the file it is the Lua. A cfm-edge that does not know the directive refuses `-t`, so remove the files before going back to one. Each transfer is two lines in the edge's error log:
`[cfm_tunnel] start: …` and `done: <which side ended it>; <bytes each way>`.

## DirectAdmin

`2222 → 12222` is TLS-terminated at the CFM listener and proxied to
`https://127.0.0.1:2222`. DirectAdmin then sees `127.0.0.1`; CFM sends the
client in `X-Forwarded-For`. To log the real visitor:

```bash
da config-set x_forwarded_from_ip "127.0.0.1" --restart
```

## Notes

- CFM never changes or deletes Imunify's chains or tables.
- API / webcall traffic skips the browser challenge, but the exploit guard
  still runs first. The list of cPanel's own API / SSO / transfer endpoints
  is cfm-edge's (`modules/cfm_flow/src/panel.rs`; CLAUDE.md §6).
- Only CFM's own clearance cookie (`cfm_clearance_p<port>` on panel ports)
  counts as a solved challenge; third-party cookies (`cf_clearance`,
  `cp_security_token`) do not. Scope and host binding:
  `docs/security/challenge-scope-mapping.md`.
- Trusted peers that must reach `cpsrvd` directly (cluster members, WHM
  Transfer Tool sources, whose `whm_xfer_download-ssl` rsync stream breaks
  behind any HTTP proxy) go in the bypass list:
  `docs/dnat-bypass.md`.
- cPanel / WHM must still be patched; this is defence in depth.
