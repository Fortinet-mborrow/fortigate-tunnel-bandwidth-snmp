"""FortiGate IPsec tunnel bandwidth dashboard.

FortiGates are configured through the web UI (name + host + SNMP credentials)
and stored in SQLite. Each device gets its own poller thread that walks the
FORTINET-FORTIGATE-MIB VPN tunnel table every POLL_INTERVAL seconds and
computes bandwidth as the delta of cumulative tunnel octet counters over
elapsed time. The frontend picks a device from a dropdown; reports and charts
are scoped to that device.

With DEMO=1 (or while no devices are configured) a simulated FortiGate is
available so the app works without hardware.
"""

import csv
import io
import os
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from flask import Flask, jsonify, request, Response

from fortigate import SNMPClient, DemoClient
from storage import Storage

POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "10"))
RETENTION_DAYS = float(os.environ.get("RETENTION_DAYS", "30"))
DB_PATH = os.environ.get("DB_PATH", "samples.db")

DEMO_DEVICE_ID = 0
DEMO_CONFIG = ("demo",)
DEMO_DEVICE = {
    "id": DEMO_DEVICE_ID,
    "name": "Demo FortiGate (simulated)",
    "host": "simulated",
    "port": 161,
    "version": "demo",
    "demo": True,
}

# Order matters: this tuple is the poller's config key, so any change to a
# device's SNMP settings rebuilds its client.
CONFIG_FIELDS = ("host", "port", "version", "community", "sec_name",
                 "auth_protocol", "auth_key", "priv_protocol", "priv_key")

app = Flask(__name__, static_folder="static", static_url_path="")
storage = Storage(DB_PATH)


def import_env_device():
    """Import a device configured via env vars (pre-web-config setups)."""
    host = os.environ.get("FORTIGATE_HOST")
    if not host:
        return
    if any(d["host"] == host for d in storage.list_devices()):
        return
    version = os.environ.get("SNMP_VERSION", "2c")
    community = os.environ.get("SNMP_COMMUNITY")
    sec_name = os.environ.get("SNMP_SEC_NAME")
    if not (community or sec_name):
        return
    storage.add_device(
        f"FortiGate {host}", host, os.environ.get("SNMP_PORT", 161), version,
        community, sec_name,
        os.environ.get("SNMP_AUTH_PROTOCOL", "sha"),
        os.environ.get("SNMP_AUTH_KEY"),
        os.environ.get("SNMP_PRIV_PROTOCOL", "aes"),
        os.environ.get("SNMP_PRIV_KEY"),
    )


class DevicePoller(threading.Thread):
    """Polls one FortiGate on its own thread, so a slow or unreachable
    device cannot stall polling of the others."""

    def __init__(self, device_id, client):
        super().__init__(daemon=True)
        self.device_id = device_id
        self.client = client
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.last_counters = {}  # tunnel -> (ts, in_bytes, out_bytes)
        self.latest = {}         # tunnel -> current snapshot
        self.error = None

    def run(self):
        while not self.stopped.is_set():
            self.poll_once()
            self.stopped.wait(POLL_INTERVAL)

    def poll_once(self):
        try:
            tunnels = self.client.get_ipsec_tunnels()
            self.error = None
        except Exception as exc:
            self.error = str(exc)
            return

        now = time.time()
        rows = []
        with self.lock:
            for t in tunnels:
                name = t["name"]
                prev = self.last_counters.get(name)
                in_bps = out_bps = None
                d_in = d_out = 0
                if prev:
                    dt = now - prev[0]
                    d_in = t["incoming_bytes"] - prev[1]
                    d_out = t["outgoing_bytes"] - prev[2]
                    if dt > 0 and d_in >= 0 and d_out >= 0:
                        in_bps = d_in * 8 / dt
                        out_bps = d_out * 8 / dt
                    else:
                        # Counter went backwards: tunnel flapped and FortiOS
                        # reset the counters. Re-baseline, record zero.
                        d_in = d_out = 0
                        in_bps = out_bps = 0.0
                self.last_counters[name] = (now, t["incoming_bytes"], t["outgoing_bytes"])
                self.latest[name] = {
                    "name": name,
                    "status": t["status"],
                    "in_bps": in_bps,
                    "out_bps": out_bps,
                    "incoming_bytes": t["incoming_bytes"],
                    "outgoing_bytes": t["outgoing_bytes"],
                    "updated": now,
                }
                if in_bps is not None:
                    rows.append((self.device_id, name, now, t["status"],
                                 in_bps, out_bps, d_in, d_out))
        storage.insert_samples(rows)

    def snapshot(self):
        with self.lock:
            return sorted(self.latest.values(), key=lambda t: t["name"])


_mgr_lock = threading.Lock()
_pollers = {}       # device_id -> DevicePoller
_configs = {}       # device_id -> config tuple the poller was built from
_build_errors = {}  # device_id -> why its client could not be constructed


def build_client(cfg):
    if cfg == DEMO_CONFIG:
        return DemoClient()
    return SNMPClient(**dict(zip(CONFIG_FIELDS, cfg)))


def desired_configs():
    devices = storage.list_devices(include_secrets=True)
    desired = {}
    if os.environ.get("DEMO") == "1" or not devices:
        desired[DEMO_DEVICE_ID] = DEMO_CONFIG
    for d in devices:
        desired[d["id"]] = tuple(d[f] for f in CONFIG_FIELDS)
    return desired


def sync_pollers():
    """Start/stop/rebuild pollers to match the device table."""
    desired = desired_configs()
    with _mgr_lock:
        for did in list(_pollers):
            if desired.get(did) != _configs.get(did):
                _pollers.pop(did).stopped.set()
                _configs.pop(did, None)
        for did in list(_build_errors):
            if desired.get(did) != _configs.get(did):
                _build_errors.pop(did, None)
                _configs.pop(did, None)
        for did, cfg in desired.items():
            if did in _pollers or did in _build_errors:
                continue
            try:
                client = build_client(cfg)
            except Exception as exc:
                # Bad/missing SNMP credentials: surface it on the device row
                # instead of killing the manager thread.
                _build_errors[did] = str(exc)
                _configs[did] = cfg
                continue
            poller = DevicePoller(did, client)
            _pollers[did] = poller
            _configs[did] = cfg
            poller.start()


def get_poller(device_id):
    with _mgr_lock:
        return _pollers.get(device_id)


def manager_loop():
    last_prune = 0
    while True:
        sync_pollers()
        now = time.time()
        if now - last_prune > 3600:
            storage.prune(now - RETENTION_DAYS * 86400)
            last_prune = now
        time.sleep(5)


def requested_device():
    """Resolve the ?device= query param to an active poller id, or None."""
    with _mgr_lock:
        ids = sorted(_pollers)
    if not ids:
        return None
    raw = request.args.get("device")
    if raw is None:
        return ids[0]
    try:
        did = int(raw)
    except ValueError:
        return None
    return did if did in ids else None


def parse_window():
    try:
        seconds = int(request.args.get("window", "3600"))
    except ValueError:
        seconds = 3600
    return max(60, min(seconds, 90 * 86400))


@app.get("/")
def index():
    return app.send_static_file("index.html")


@app.get("/api/status")
def api_status():
    return jsonify({"poll_interval": POLL_INTERVAL})


# ---- device management --------------------------------------------------

@app.get("/api/devices")
def api_devices():
    with _mgr_lock:
        errors = {did: p.error for did, p in _pollers.items()}
        errors.update(_build_errors)
        active = set(_pollers)
    out = []
    if DEMO_DEVICE_ID in active:
        out.append({**DEMO_DEVICE, "error": errors.get(DEMO_DEVICE_ID)})
    for d in storage.list_devices():
        d["demo"] = False
        d["error"] = errors.get(d["id"])
        out.append(d)
    return jsonify(out)


def device_payload():
    """Parse the SNMP device form. Blank secrets mean 'keep the stored value'
    on update, so they come back as None rather than ''."""
    data = request.get_json(silent=True) or {}
    text = lambda key: (data.get(key) or "").strip()
    secret = lambda key: (data.get(key) or "").strip() or None
    try:
        port = int(data.get("port") or 161)
    except (TypeError, ValueError):
        port = 161
    return {
        "name": text("name"),
        "host": text("host"),
        "port": port,
        "version": text("version") or "2c",
        "community": secret("community"),
        "sec_name": text("sec_name") or None,
        "auth_protocol": text("auth_protocol") or "sha",
        "auth_key": secret("auth_key"),
        "priv_protocol": text("priv_protocol") or "aes",
        "priv_key": secret("priv_key"),
    }


def validate_device(fields, *, creating):
    if not (fields["name"] and fields["host"]):
        return "name and host are required"
    if fields["version"] not in ("2c", "3"):
        return "SNMP version must be 2c or 3 (v1 cannot carry Counter64)"
    if fields["version"] == "2c":
        if creating and not fields["community"]:
            return "SNMPv2c requires a community string"
    else:
        if not fields["sec_name"]:
            return "SNMPv3 requires a security name"
        if creating and fields["auth_protocol"] != "none" and not fields["auth_key"]:
            return "SNMPv3 auth protocol selected but no auth key given"
        if creating and fields["priv_protocol"] != "none" and not fields["priv_key"]:
            return "SNMPv3 priv protocol selected but no priv key given"
    return None


@app.post("/api/devices")
def api_add_device():
    fields = device_payload()
    problem = validate_device(fields, creating=True)
    if problem:
        return jsonify({"error": problem}), 400
    try:
        did = storage.add_device(**fields)
    except Exception:
        return jsonify({"error": f'a FortiGate named "{fields["name"]}" already exists'}), 400
    sync_pollers()
    return jsonify({"id": did}), 201


@app.put("/api/devices/<int:device_id>")
def api_update_device(device_id):
    if storage.get_device(device_id) is None:
        return jsonify({"error": "no such device"}), 404
    fields = device_payload()
    problem = validate_device(fields, creating=False)
    if problem:
        return jsonify({"error": problem}), 400
    try:
        storage.update_device(device_id, **fields)
    except Exception:
        return jsonify({"error": f'a FortiGate named "{fields["name"]}" already exists'}), 400
    sync_pollers()
    return jsonify({"ok": True})


@app.delete("/api/devices/<int:device_id>")
def api_delete_device(device_id):
    if storage.get_device(device_id) is None:
        return jsonify({"error": "no such device"}), 404
    storage.delete_device(device_id)
    sync_pollers()
    return jsonify({"ok": True})


@app.post("/api/devices/test")
def api_test_device():
    """Walk the VPN table with the submitted config without saving it. For an
    existing device, blank secrets fall back to the stored ones."""
    data = request.get_json(silent=True) or {}
    fields = device_payload()
    if data.get("id"):
        stored = storage.get_device(int(data["id"]), include_secrets=True) or {}
        for key in ("community", "auth_key", "priv_key"):
            if not fields[key]:
                fields[key] = stored.get(key)
    if not fields["host"]:
        return jsonify({"ok": False, "error": "host is required"})
    try:
        client = SNMPClient(**{k: fields[k] for k in CONFIG_FIELDS})
        tunnels = client.get_ipsec_tunnels()
        return jsonify({"ok": True, "tunnels": len(tunnels)})
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)})


# ---- bandwidth data ------------------------------------------------------

@app.get("/api/tunnels")
def api_tunnels():
    did = requested_device()
    if did is None:
        return jsonify([])
    poller = get_poller(did)
    return jsonify(poller.snapshot() if poller else [])


@app.get("/api/history")
def api_history():
    did = requested_device()
    if did is None:
        return jsonify([])
    tunnel = request.args.get("tunnel", "")
    since = time.time() - parse_window()
    return jsonify(storage.history(did, tunnel, since))


@app.get("/api/overview")
def api_overview():
    did = requested_device()
    if did is None:
        return jsonify([])
    since = time.time() - parse_window()
    return jsonify(storage.overview(did, since))


@app.get("/api/report")
def api_report():
    did = requested_device()
    window = parse_window()
    tunnel = request.args.get("tunnel") or None
    tunnels = (storage.report(did, time.time() - window, tunnel)
               if did is not None else [])
    return jsonify({
        "device": did,
        "tunnel": tunnel,
        "window": window,
        "generated": time.time(),
        "tunnels": tunnels,
    })


@app.get("/api/report.csv")
def api_report_csv():
    did = requested_device()
    window = parse_window()
    tunnel = request.args.get("tunnel") or None
    rows = (storage.report(did, time.time() - window, tunnel)
            if did is not None else [])
    if did == DEMO_DEVICE_ID:
        device_name = "demo"
    else:
        device = storage.get_device(did) if did is not None else None
        device_name = device["name"] if device else "unknown"

    # Report timestamp in the timezone the dashboard is displaying
    # (?tz=IANA-name); fall back to the server's local zone.
    tz_name = request.args.get("tz") or ""
    tzinfo = None
    if tz_name:
        try:
            tzinfo = ZoneInfo(tz_name)
        except Exception:
            tz_name = ""
    now_dt = datetime.now(tzinfo) if tzinfo else datetime.now().astimezone()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["# FortiGate IPsec tunnel bandwidth report"])
    writer.writerow([f"# device: {device_name}"])
    writer.writerow([f"# scope: {tunnel or 'all tunnels'}"])
    writer.writerow([f"# window: last {window} seconds"])
    writer.writerow([
        f"# generated: {now_dt.strftime('%Y-%m-%d %H:%M:%S %Z')}"
        f" ({tz_name or 'server local'})"
    ])
    writer.writerow([
        "device", "tunnel", "samples", "availability_pct",
        "avg_in_mbps", "peak_in_mbps", "avg_out_mbps", "peak_out_mbps",
        "total_in_mb", "total_out_mb",
    ])
    for r in rows:
        writer.writerow([
            device_name, r["tunnel"], r["samples"],
            round(r["availability"] * 100, 2),
            round(r["avg_in_bps"] / 1e6, 3), round(r["peak_in_bps"] / 1e6, 3),
            round(r["avg_out_bps"] / 1e6, 3), round(r["peak_out_bps"] / 1e6, 3),
            round(r["total_in_bytes"] / 1e6, 2),
            round(r["total_out_bytes"] / 1e6, 2),
        ])
    scope = f"{device_name}-{tunnel}" if tunnel else device_name
    safe_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in scope)
    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition":
                 f"attachment; filename={safe_name}-tunnel-report-{window}s.csv"},
    )


import_env_device()
sync_pollers()
threading.Thread(target=manager_loop, daemon=True).start()

if __name__ == "__main__":
    app.run(host=os.environ.get("BIND", "127.0.0.1"),
            port=int(os.environ.get("PORT", "8080")))
