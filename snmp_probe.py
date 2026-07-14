"""Diagnostic: dump what a FortiGate actually exposes over SNMP, to explain an
empty fgVpnTunTable when tunnels exist.

Walks, in order: sysDescr (basic reachability), the whole Fortinet VPN subtree
(fgVpn), the specific tunnel table (fgVpnTunTable), and IF-MIB ifName (route-
based / interface-mode tunnels show up here even when fgVpnTunTable is empty).

Usage (SNMPv2c):
    .venv/bin/python snmp_probe.py <host> [community] [port]
    .venv/bin/python snmp_probe.py 10.0.0.1 public

It only reads, and prints raw OID = value pairs — no interpretation, so you can
see exactly what the box returns.
"""

import asyncio
import sys

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    walk_cmd,
)

PROBES = [
    ("sysDescr (reachability)", "1.3.6.1.2.1.1.1"),
    ("fgVpn subtree (all Fortinet VPN objects)", "1.3.6.1.4.1.12356.101.12"),
    ("fgVpnTunTable (what the app walks)", "1.3.6.1.4.1.12356.101.12.2.2"),
    ("ifName (IF-MIB — interface-mode tunnels)", "1.3.6.1.2.1.31.1.1.1.1"),
]
MAX_ROWS = 80


async def walk(engine, auth, target, base):
    rows = []
    async for err_ind, err_status, err_index, var_binds in walk_cmd(
        engine, auth, target, ContextData(),
        ObjectType(ObjectIdentity(base)), lexicographicMode=False,
    ):
        if err_ind:
            raise RuntimeError(str(err_ind))
        if err_status:
            raise RuntimeError(f"{err_status.prettyPrint()} at {err_index}")
        for oid, value in var_binds:
            rows.append((str(oid), value.prettyPrint()))
        if len(rows) >= MAX_ROWS:
            break
    return rows


async def main(host, community, port):
    engine = SnmpEngine()
    auth = CommunityData(community, mpModel=1)  # v2c
    try:
        target = await UdpTransportTarget.create((host, port), timeout=5, retries=1)
        for label, base in PROBES:
            print(f"\n=== {label}\n    {base} ===")
            try:
                rows = await walk(engine, auth, target, base)
            except Exception as exc:
                print(f"  ERROR: {exc}")
                continue
            if not rows:
                print("  (empty — device returned nothing under this subtree)")
                continue
            for oid, value in rows[:MAX_ROWS]:
                print(f"  {oid} = {value}")
            if len(rows) >= MAX_ROWS:
                print(f"  ... (stopped at {MAX_ROWS} rows)")
    finally:
        try:
            engine.close_dispatcher()
        except Exception:
            pass


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: snmp_probe.py <host> [community] [port]")
        sys.exit(2)
    host = sys.argv[1]
    community = sys.argv[2] if len(sys.argv) > 2 else "public"
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 161
    asyncio.run(main(host, community, port))
