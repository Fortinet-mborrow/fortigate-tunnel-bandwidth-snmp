"""FortiGate SNMP client for IPsec tunnel statistics.

Walks FORTINET-FORTIGATE-MIB `fgVpnTunTable` (1.3.6.1.4.1.12356.101.12.2.2.1),
which exposes one row per IPsec phase-2 selector:

    .2  fgVpnTunEntPhase1Name   tunnel name
    .3  fgVpnTunEntPhase2Name   selector name
    .18 fgVpnTunEntInOctets     bytes received  (Counter64)
    .19 fgVpnTunEntOutOctets    bytes sent      (Counter64)
    .20 fgVpnTunEntStatus       up / down

Rows are grouped by phase-1 name and their octet counters summed, so a tunnel
with several selectors reports one total — the same shape the poller expects:
{name, status, incoming_bytes, outgoing_bytes}. Counters are cumulative and
reset when a tunnel flaps; app.py re-baselines on that.

The octet counters are Counter64, which SNMPv1 cannot carry — use v2c or v3.
Table row indices are not stable across renegotiation, so columns are joined
by index within a single collection pass and keyed by name thereafter.

Also provides DemoClient, a simulator so the app runs without a firewall.
"""

import asyncio
import math
import random
import time

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    usmAesCfb128Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmHMAC384SHA512AuthProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)

TUN_ENTRY = "1.3.6.1.4.1.12356.101.12.2.2.1"
COLUMNS = {"phase1": 2, "phase2": 3, "in": 18, "out": 19, "status": 20}

# fgVpnTunEntStatus is an integer enum; 2 == up on the builds we've seen.
# Verify against your FortiOS with: snmpwalk -v2c -c <community> <fgt> 1.3.6.1.4.1.12356.101.12.2.2.1.20
STATUS_UP = 2

AUTH_PROTOCOLS = {
    "none": usmNoAuthProtocol,
    "md5": usmHMACMD5AuthProtocol,
    "sha": usmHMACSHAAuthProtocol,
    "sha256": usmHMAC192SHA256AuthProtocol,
    "sha512": usmHMAC384SHA512AuthProtocol,
}
PRIV_PROTOCOLS = {
    "none": usmNoPrivProtocol,
    "des": usmDESPrivProtocol,
    "aes": usmAesCfb128Protocol,
    "aes256": usmAesCfb256Protocol,
}


class SNMPError(Exception):
    pass


def _is_up(value):
    """fgVpnTunEntStatus -> bool. Tolerates ints and textual renderings."""
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in ("up", "down"):
        return text == "up"
    try:
        return int(value) == STATUS_UP
    except (TypeError, ValueError):
        return False


def normalize(columns):
    """Join walked columns (index -> value) into per-tunnel totals.

    Selectors sharing a phase-1 name are summed; the tunnel counts as up if
    any of its selectors is up — mirroring how FortiOS reports proxyids.
    """
    tunnels = {}
    for index, phase1 in columns["phase1"].items():
        name = str(phase1)
        tunnel = tunnels.setdefault(name, {
            "name": name, "status": "down",
            "incoming_bytes": 0, "outgoing_bytes": 0,
        })
        tunnel["incoming_bytes"] += int(columns["in"].get(index, 0) or 0)
        tunnel["outgoing_bytes"] += int(columns["out"].get(index, 0) or 0)
        if _is_up(columns["status"].get(index)):
            tunnel["status"] = "up"
    return sorted(tunnels.values(), key=lambda t: t["name"])


class SNMPClient:
    def __init__(self, host, port=161, version="2c", community="public",
                 sec_name=None, auth_protocol="sha", auth_key=None,
                 priv_protocol="aes", priv_key=None, timeout=5, retries=1):
        self.host = host
        self.port = int(port or 161)
        self.version = str(version)
        self.community = community
        self.sec_name = sec_name
        self.auth_protocol = (auth_protocol or "none").lower()
        self.auth_key = auth_key or None
        self.priv_protocol = (priv_protocol or "none").lower()
        self.priv_key = priv_key or None
        self.timeout = timeout
        self.retries = retries
        self._auth = self._build_auth()

    def _build_auth(self):
        if self.version == "3":
            if not self.sec_name:
                raise SNMPError("SNMPv3 requires a security name (user).")
            if self.auth_protocol not in AUTH_PROTOCOLS:
                raise SNMPError(f"Unknown auth protocol: {self.auth_protocol}")
            if self.priv_protocol not in PRIV_PROTOCOLS:
                raise SNMPError(f"Unknown priv protocol: {self.priv_protocol}")
            return UsmUserData(
                self.sec_name, self.auth_key, self.priv_key,
                authProtocol=AUTH_PROTOCOLS[self.auth_protocol],
                privProtocol=PRIV_PROTOCOLS[self.priv_protocol],
            )
        if self.version != "2c":
            raise SNMPError(
                f"Unsupported SNMP version {self.version!r}; the Counter64 "
                "octet counters require v2c or v3."
            )
        if not self.community:
            raise SNMPError("SNMPv2c requires a community string.")
        # mpModel=1 selects SNMPv2c (mpModel=0 would be v1, which cannot
        # carry the Counter64 octet counters).
        return CommunityData(self.community, mpModel=1)

    async def _walk_column(self, engine, target, column):
        prefix = f"{TUN_ENTRY}.{column}"
        values = {}
        async for err_ind, err_status, err_index, var_binds in bulk_walk_cmd(
            engine, self._auth, target, ContextData(), 0, 25,
            ObjectType(ObjectIdentity(prefix)), lexicographicMode=False,
        ):
            if err_ind:
                raise SNMPError(str(err_ind))
            if err_status:
                raise SNMPError(
                    f"{err_status.prettyPrint()} at index {err_index}"
                )
            for oid, value in var_binds:
                oid_text = str(oid)
                if not oid_text.startswith(prefix + "."):
                    continue
                values[oid_text[len(prefix) + 1:]] = value
        return values

    async def _collect(self):
        engine = SnmpEngine()
        try:
            target = await UdpTransportTarget.create(
                (self.host, self.port), timeout=self.timeout, retries=self.retries
            )
            return {
                key: await self._walk_column(engine, target, column)
                for key, column in COLUMNS.items()
            }
        finally:
            try:
                engine.close_dispatcher()
            except Exception:
                pass

    def get_ipsec_tunnels(self):
        """Return a list of {name, status, incoming_bytes, outgoing_bytes}."""
        try:
            columns = asyncio.run(self._collect())
        except SNMPError:
            raise
        except Exception as exc:
            raise SNMPError(f"SNMP query to {self.host}:{self.port} failed: {exc}")
        if not columns["phase1"]:
            raise SNMPError(
                "No rows in fgVpnTunTable — no IPsec tunnels configured, or "
                "the credentials lack access to the Fortinet VPN MIB."
            )
        return normalize(columns)


class DemoClient:
    """Simulates a handful of IPsec tunnels with realistic-ish traffic.

    Counters are cumulative and advance based on wall-clock time between
    calls, with a slow sinusoidal load curve plus noise. One tunnel flaps
    occasionally to exercise counter-reset handling.
    """

    def __init__(self):
        now = time.time()
        self.tunnels = {
            "HQ-to-Branch-NYC":    {"base_bps": 42e6, "in": 0, "out": 0, "up": True, "flappy": False},
            "HQ-to-Branch-LON":    {"base_bps": 18e6, "in": 0, "out": 0, "up": True, "flappy": False},
            "HQ-to-Branch-TOK":    {"base_bps": 7e6,  "in": 0, "out": 0, "up": True, "flappy": False},
            "HQ-to-DR-Site":       {"base_bps": 95e6, "in": 0, "out": 0, "up": True, "flappy": False},
            "HQ-to-Partner-VPN":   {"base_bps": 2e6,  "in": 0, "out": 0, "up": True, "flappy": True},
        }
        self.last = now

    def get_ipsec_tunnels(self):
        now = time.time()
        dt = max(now - self.last, 0)
        self.last = now

        out = []
        for name, t in self.tunnels.items():
            if t["flappy"] and random.random() < 0.02:
                t["up"] = not t["up"]
                if t["up"]:  # tunnel came back up: counters reset
                    t["in"] = t["out"] = 0
            if t["up"]:
                # Slow load swing (~10 min period) plus jitter.
                load = 0.55 + 0.4 * math.sin(now / 600 + hash(name) % 7)
                jitter = random.uniform(0.7, 1.3)
                in_bps = t["base_bps"] * load * jitter
                out_bps = in_bps * random.uniform(0.25, 0.5)
                t["in"] += int(in_bps / 8 * dt)
                t["out"] += int(out_bps / 8 * dt)
            out.append({
                "name": name,
                "status": "up" if t["up"] else "down",
                "incoming_bytes": t["in"],
                "outgoing_bytes": t["out"],
            })
        return out
