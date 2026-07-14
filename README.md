# FortiGate IPsec Tunnel Bandwidth Dashboard (SNMP)

A small web app that polls one or more FortiGates over **SNMP**, computes
per-tunnel bandwidth for IPsec tunnels, and serves a live dashboard with
bandwidth graphs and exportable reports.

> **Sibling project:** `fortigate-tunnel-bandwidth` is the same dashboard
> collecting over the FortiOS **REST** API instead. The dashboard, storage,
> reports and exports are identical — only the collector differs.

## Choosing SNMP or REST

| | SNMP (this project) | REST (`fortigate-tunnel-bandwidth`) |
|---|---|---|
| Transport | UDP/161, v2c or v3 | HTTPS + bearer token |
| Credential | community string, or v3 user + auth/priv keys | REST API admin token |
| Per-VDOM polling | handled FortiGate-side | `?vdom=` query parameter |
| Data source | `fgVpnTunTable` (Counter64 octets) | `GET /api/v2/monitor/vpn/ipsec` |
| Good when | SNMP is already enabled / NMS-style polling; no API tokens to manage | you want TLS, simple auth, per-VDOM scoping |

SNMPv1 is not supported here: the octet counters are Counter64, which v1
cannot carry. Prefer v3 — v2c community strings travel in cleartext.

## How it works

FortiGates expose cumulative IPsec octet counters in `FORTINET-FORTIGATE-MIB`,
but *which* table is populated varies by FortiOS version/model. The client
walks these in order and uses the first that returns rows:

| Table | Entry OID | name / in / out / status columns |
|---|---|---|
| `fgVpn2TunTable` | `…12.4.2.1` | `.2` / `.24` / `.25` / `.26` (`down(1),up(2)`) |
| `fgVpnTunTable` | `…12.2.2.1` | `.2` / `.18` / `.19` / `.20` (`up(2)`) |
| `fgVpn2DialupTable` | `…12.4.1.1` | `.16` / `.14` / `.15` / — |

(Full base: `1.3.6.1.4.1.12356.101.12`.) All octet counters are **Counter64**.
`fgVpn2DialupTable` has **no status column** — it lists only established SAs,
so a row's presence means *up*, and its name column carries a `_<n>` selector
suffix that the client strips (`GVILLE_BOULDER_0` → `GVILLE_BOULDER`).

Each configured FortiGate gets its own poller thread that walks the winning
table every `POLL_INTERVAL` seconds (default 10), joins its columns by row
index, groups rows by tunnel name (summing octets; up if any row is up), and
computes:

    bandwidth (bps) = (counter_now − counter_previous) × 8 / seconds_elapsed

Samples are stored in SQLite so reports survive restarts. When a tunnel
flaps, FortiOS resets its counters; the poller detects the counter going
backwards and re-baselines instead of reporting a bogus negative rate.

The octet counters are **Counter64**, which SNMPv1 cannot carry — only v2c
and v3 are supported. Table row indices are not stable across renegotiation,
so columns are joined within a single walk and keyed by tunnel name after.

## Managing FortiGates

FortiGates are configured in the web UI: click **Manage FortiGates**, then
add each device with a name, host/IP, SNMP port (default 161), and either
**v2c** (community string) or **v3** (security name plus auth/priv protocols
and keys). **Test connection** walks the VPN table before you save. All
configured devices are polled continuously; the **FortiGate dropdown** in the
header selects which one the report page shows.

SNMP credentials are stored in the local SQLite database (plaintext) and are
never sent back to the browser. Leave a secret blank when editing to keep the
stored value. Protect the database file accordingly.

Prefer **SNMPv3**: v2c community strings travel in cleartext on the wire.

To enable SNMP on a FortiGate:

1. **System → SNMP**: enable the agent, then create an **SNMP v3 user**
   (auth + priv) or a v2c community.
2. Restrict the community/user to the IP of the machine running this app
   (SNMP hosts / trusted hosts).
3. Allow **SNMP** administrative access on the interface facing this app —
   FortiGate blocks SNMP on WAN by default.

## The dashboard

Per selected FortiGate and time window (15 min – 7 days), with a **Tunnel
dropdown** that switches between all-tunnels and single-tunnel scope:

- **Report table** — per tunnel: status, current in/out rate, average and
  peak rates each direction, total bytes transferred, and availability
  (% of polls where the tunnel was up).
- **All tunnels scope** — a *total bandwidth* graph (aggregate in/out over
  time) and a *tunnel comparison* graph (avg and peak per tunnel), plus a
  detail graph for any tunnel clicked in the table.
- **Single tunnel scope** — the all-tunnels graphs are dropped; the table
  and the bandwidth graph cover just that tunnel.
- **Coverage note** — the report header flags when collected data covers
  less than the selected window (e.g. just after startup or following
  downtime), since charts can only plot samples that exist.
- **Export CSV / Export PDF** — both honor the selected device, tunnel
  scope, and window. The PDF includes the report table and the graphs as
  rendered on screen. The CSV begins with comment (`#`) metadata rows
  naming the device, scope, window, and a timezone-stamped generation time.
- **Timezone selector** — chart timestamps, the coverage note, the PDF
  metadata, and the CSV generation time render in the chosen IANA timezone
  (default: browser local). The choice is remembered per browser.

## Running

```sh
cd fortigate-tunnel-bandwidth-snmp
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python app.py
```

Then open <http://127.0.0.1:8080> and add your FortiGates under
**Manage FortiGates**. Until a device is added (or with `DEMO=1`), a
simulated "Demo FortiGate" is available so you can explore the UI.

### Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `DEMO` | — | `1` keeps the simulated FortiGate even when real ones exist |
| `POLL_INTERVAL` | `10` | Seconds between SNMP walks |
| `RETENTION_DAYS` | `30` | Sample retention in SQLite |
| `DB_PATH` | `samples.db` | SQLite file location (devices + samples) |
| `PORT` / `BIND` | `8080` / `127.0.0.1` | Web server listen address |
| `FORTIGATE_HOST` / `SNMP_PORT` / `SNMP_VERSION` | — | Optional bootstrap device, imported on startup |
| `SNMP_COMMUNITY` | — | v2c community for the bootstrap device |
| `SNMP_SEC_NAME` / `SNMP_AUTH_PROTOCOL` / `SNMP_AUTH_KEY` / `SNMP_PRIV_PROTOCOL` / `SNMP_PRIV_KEY` | — | v3 credentials for the bootstrap device |

See [.env.example](.env.example) for the full list.

## API

| Endpoint | Returns |
|---|---|
| `GET /api/devices` | Configured FortiGates with poll status (secrets redacted) |
| `POST /api/devices` | Add a device `{name, host, port?, version, community?, sec_name?, auth_protocol?, auth_key?, priv_protocol?, priv_key?}` |
| `PUT /api/devices/<id>` | Update a device (blank secrets keep the stored ones) |
| `DELETE /api/devices/<id>` | Remove a device and its samples |
| `POST /api/devices/test` | Test a config without saving it |
| `GET /api/tunnels?device=N` | Live tunnel list with current rates |
| `GET /api/overview?device=N&window=3600` | Aggregate in/out across tunnels per poll |
| `GET /api/history?device=N&tunnel=NAME&window=3600` | Per-poll samples for one tunnel |
| `GET /api/report?device=N&window=3600[&tunnel=NAME]` | Per-tunnel avg/peak/total/availability |
| `GET /api/report.csv?device=N&window=3600[&tunnel=NAME][&tz=ZONE]` | Same report as CSV download; `tz` is an IANA zone for the generation-time header |

## FortiSOAR

A design + build guide for reproducing the scheduled bandwidth reporting as
FortiSOAR playbooks (collector + aggregation/report + retention, backed by a
custom module and native Reports/Dashboards) lives in its own repository,
`fortisoar-ipsec-bandwidth-playbooks`. That project's connector uses the
FortiOS **REST** monitor API (`GET /api/v2/monitor/vpn/ipsec`), not SNMP.

## Notes & limitations

- The app binds to `127.0.0.1` by default and has no authentication of its
  own — put it behind a reverse proxy with auth before exposing it beyond
  localhost. Anyone who can reach the app can manage devices (though not
  read stored secrets).
- **SNMPv1 is not supported.** The octet counters are Counter64, which v1
  cannot carry. v2c works but sends the community string in cleartext;
  prefer v3 with auth + priv.
- **Which table your device uses varies.** Many builds leave the classic
  `fgVpnTunTable` empty and populate `fgVpn2DialupTable` (established SAs) or
  `fgVpn2TunTable` instead; the client tries all three. If none has rows,
  `snmp_probe.py <host> <community>` dumps the whole `fgVpn` subtree so you can
  see what the box actually exposes.
- **Status from the dialup table is presence-based.** `fgVpn2DialupTable` has
  no status column, so tunnels appear only while an SA is established; a
  down tunnel simply drops out of the table (rather than showing `down`).
- **VDOMs** are no longer selectable per device — SNMP scoping across VDOMs
  is handled on the FortiGate side, unlike the REST API's `?vdom=` parameter.
- Rates are averaged over the poll interval, so bursts shorter than
  `POLL_INTERVAL` are smoothed out. Lower the interval for finer
  resolution (FortiGates handle 5–10 s polling comfortably).
- Counter resets on tunnel flap mean traffic transferred during the poll
  interval that spans the flap is not counted.
- Upgrading from the REST-era build renames the old `devices` table to
  `devices_rest_backup` (nothing is dropped) and carries over each device's
  name and host. Re-enter SNMP credentials per device; until you do, the
  device row shows a clear credential error.
- Chart.js and jsPDF are vendored under `static/vendor/` and served by the
  app itself, so the dashboard needs no internet access and works behind
  browser content blockers (a CDN-hosted copy was previously blocked by
  Firefox tracking protection). Update those files to upgrade the libraries.
