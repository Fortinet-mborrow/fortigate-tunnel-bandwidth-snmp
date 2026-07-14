"""FortiGate SNMP client for IPsec tunnel statistics.

FortiOS exposes IPsec byte counters in several FORTINET-FORTIGATE-MIB tables,
and which one is populated varies by version/model. This client tries each in
order and uses the first that returns rows:

  fgVpn2TunTable   1.3.6.1.4.1.12356.101.12.4.2.1
      .2 Phase1Name  .24 InOctets(C64)  .25 OutOctets(C64)  .26 Status{down1,up2}
  fgVpnTunTable    1.3.6.1.4.1.12356.101.12.2.2.1   (the classic table)
      .2 Phase1Name  .18 InOctets(C64)  .19 OutOctets(C64)  .20 Status(up=2)
  fgVpn2DialupTable 1.3.6.1.4.1.12356.101.12.4.1.1
      .16 Phase1Name .14 InOctets(C64)  .15 OutOctets(C64)  (no status column —
      the table lists only established SAs, so a row's presence means "up")

Rows are grouped by tunnel name and their octet counters summed, so a tunnel
with several phase-2 selectors reports one total — the shape the poller
expects: {name, status, incoming_bytes, outgoing_bytes}. Counters are
cumulative and reset when a tunnel flaps; app.py re-baselines on that.

The octet counters are Counter64, which SNMPv1 cannot carry — use v2c or v3.
Row indices are not stable across renegotiation, so columns are joined by index
within a single collection pass and keyed by name thereafter.

Also provides DemoClient, a simulator so the app runs without a firewall.
"""

import asyncio
import math
import random
import re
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

# Candidate tunnel tables, tried in order; the first with rows wins. Each maps
# the column numbers we need. status=None means the table only lists
# established SAs, so every row counts as up. strip_suffix removes a trailing
# "_<n>" selector suffix from the name (the dialup table's name carries it).
VPN_TABLES = [
    {"label": "fgVpn2TunTable", "entry": "1.3.6.1.4.1.12356.101.12.4.2.1",
     "name": 2, "in": 24, "out": 25, "status": 26, "up": 2, "strip_suffix": False},
    {"label": "fgVpnTunTable", "entry": "1.3.6.1.4.1.12356.101.12.2.2.1",
     "name": 2, "in": 18, "out": 19, "status": 20, "up": 2, "strip_suffix": False},
    {"label": "fgVpn2DialupTable", "entry": "1.3.6.1.4.1.12356.101.12.4.1.1",
     "name": 16, "in": 14, "out": 15, "status": None, "up": None, "strip_suffix": True},
]

_SELECTOR_SUFFIX = re.compile(r"_\d+$")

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


def _is_up(value, up_value):
    """Tunnel status column -> bool. Tolerates ints and textual renderings."""
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in ("up", "down"):
        return text == "up"
    try:
        return int(value) == up_value
    except (TypeError, ValueError):
        return False


def normalize(columns, table):
    """Join walked columns (index -> value) into per-tunnel totals.

    Rows sharing a tunnel name are summed; the tunnel is up if any of its rows
    is up (or, for a status-less table, simply by being present).
    """
    has_status = table["status"] is not None
    tunnels = {}
    for index, raw_name in columns["name"].items():
        name = str(raw_name)
        if table["strip_suffix"]:
            name = _SELECTOR_SUFFIX.sub("", name)
        tunnel = tunnels.setdefault(name, {
            "name": name,
            "status": "down" if has_status else "up",
            "incoming_bytes": 0, "outgoing_bytes": 0,
        })
        tunnel["incoming_bytes"] += int(columns["in"].get(index, 0) or 0)
        tunnel["outgoing_bytes"] += int(columns["out"].get(index, 0) or 0)
        if has_status and _is_up(columns["status"].get(index), table["up"]):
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

    async def _walk_column(self, engine, target, entry, column):
        prefix = f"{entry}.{column}"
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
        """Walk the candidate tables in order; return (columns, table) for the
        first one with rows, else ({}, None)."""
        engine = SnmpEngine()
        try:
            target = await UdpTransportTarget.create(
                (self.host, self.port), timeout=self.timeout, retries=self.retries
            )
            for table in VPN_TABLES:
                names = await self._walk_column(engine, target, table["entry"], table["name"])
                if not names:
                    continue
                columns = {
                    "name": names,
                    "in": await self._walk_column(engine, target, table["entry"], table["in"]),
                    "out": await self._walk_column(engine, target, table["entry"], table["out"]),
                }
                if table["status"] is not None:
                    columns["status"] = await self._walk_column(
                        engine, target, table["entry"], table["status"])
                return columns, table
            return {}, None
        finally:
            try:
                engine.close_dispatcher()
            except Exception:
                pass

    def get_ipsec_tunnels(self):
        """Return a list of {name, status, incoming_bytes, outgoing_bytes}."""
        try:
            columns, table = asyncio.run(self._collect())
        except SNMPError:
            raise
        except Exception as exc:
            raise SNMPError(f"SNMP query to {self.host}:{self.port} failed: {exc}")
        if table is None:
            raise SNMPError(
                "No IPsec tunnel rows found in fgVpn2TunTable, fgVpnTunTable or "
                "fgVpn2DialupTable — no tunnels are established, or the "
                "credentials/VDOM cannot see the Fortinet VPN MIB."
            )
        return normalize(columns, table)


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
