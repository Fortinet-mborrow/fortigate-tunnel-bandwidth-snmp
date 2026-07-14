"""Tests for the SNMP client's pure logic.

The network walk can't be exercised without a FortiGate, but the parts that
actually carry the risk — joining walked columns by row index, summing
phase-2 selectors into per-tunnel totals, the up/down enum, and credential
validation — are pure and tested here.

Run:  .venv/bin/python test_snmp.py
"""

import sys

from fortigate import SNMPClient, SNMPError, VPN_TABLES, _is_up, normalize

TABLE = {t["label"]: t for t in VPN_TABLES}
passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("  ok   ", name)
    else:
        failed += 1
        print("  FAIL ", name)


def expect_error(name, fn, fragment):
    try:
        fn()
        check(name, False)
    except SNMPError as err:
        check(name, fragment.lower() in str(err).lower())


# A status-bearing table (fgVpnTunTable): two selectors on HQ-to-DR (one up,
# one down), one down-only tunnel, and one whose status row is missing.
STATUS_COLS = {
    "name":   {"1.1": "HQ-to-DR", "1.2": "HQ-to-DR", "2.1": "Branch", "3.1": "Ghost"},
    "in":     {"1.1": 100, "1.2": 25, "2.1": 7},
    "out":    {"1.1": 40, "1.2": 5, "2.1": 3},
    "status": {"1.1": 2, "1.2": 1, "2.1": 1},
}

print("normalize() — status-bearing table (fgVpnTunTable):")
tunnels = normalize(STATUS_COLS, TABLE["fgVpnTunTable"])
by = {t["name"]: t for t in tunnels}
check("groups selectors by name", len(tunnels) == 3)
check("sums selector octets (100+25 in / 40+5 out)",
      by["HQ-to-DR"]["incoming_bytes"] == 125 and by["HQ-to-DR"]["outgoing_bytes"] == 45)
check("up when any selector is up", by["HQ-to-DR"]["status"] == "up")
check("down when no selector is up", by["Branch"]["status"] == "down")
check("missing counter columns default to 0",
      by["Ghost"]["incoming_bytes"] == 0 and by["Ghost"]["outgoing_bytes"] == 0)
check("missing status row -> down", by["Ghost"]["status"] == "down")
check("sorted by name", [t["name"] for t in tunnels] == ["Branch", "Ghost", "HQ-to-DR"])

# The status-less dialup table, from this user's real OID data: names carry a
# "_0" selector suffix and there is no status column (presence == up).
DIALUP_COLS = {
    "name": {"1": "GVILLE_BOULDER_0", "2": "QT_Wavespray_0"},
    "in":   {"1": 97529456, "2": 7552396},
    "out":  {"1": 42665263, "2": 1585571},
}

print("normalize() — status-less dialup table (fgVpn2DialupTable):")
dtun = {t["name"]: t for t in normalize(DIALUP_COLS, TABLE["fgVpn2DialupTable"])}
check("strips _N selector suffix from name", set(dtun) == {"GVILLE_BOULDER", "QT_Wavespray"})
check("carries octet counters through",
      dtun["GVILLE_BOULDER"]["incoming_bytes"] == 97529456
      and dtun["GVILLE_BOULDER"]["outgoing_bytes"] == 42665263)
check("row presence means up (no status column)",
      dtun["GVILLE_BOULDER"]["status"] == "up" and dtun["QT_Wavespray"]["status"] == "up")

print("_is_up():")
check("2 -> up", _is_up(2, 2) is True)
check("1 -> down", _is_up(1, 2) is False)
check("'2' -> up", _is_up("2", 2) is True)
check("textual 'up'", _is_up("up", 2) is True)
check("textual 'down'", _is_up("down", 2) is False)
check("None -> down", _is_up(None, 2) is False)
check("garbage -> down", _is_up("banana", 2) is False)

print("credential validation:")
expect_error("v1 rejected (Counter64 needs v2c/v3)",
             lambda: SNMPClient("h", version="1", community="c"), "v2c or v3")
expect_error("v2c without community rejected",
             lambda: SNMPClient("h", version="2c", community=""), "community")
expect_error("v3 without security name rejected",
             lambda: SNMPClient("h", version="3"), "security name")
expect_error("unknown auth protocol rejected",
             lambda: SNMPClient("h", version="3", sec_name="u", auth_protocol="rot13"),
             "auth protocol")
expect_error("unknown priv protocol rejected",
             lambda: SNMPClient("h", version="3", sec_name="u",
                                auth_protocol="sha", priv_protocol="rot13"),
             "priv protocol")

print("client construction:")
c2 = SNMPClient("fw.example.com", port="161", version="2c", community="public")
check("v2c builds CommunityData", type(c2._auth).__name__ == "CommunityData")
check("port coerced to int", c2.port == 161 and isinstance(c2.port, int))
c3 = SNMPClient("fw", version="3", sec_name="u", auth_protocol="sha256",
                auth_key="a" * 8, priv_protocol="aes256", priv_key="b" * 8)
check("v3 builds UsmUserData", type(c3._auth).__name__ == "UsmUserData")
check("v3 protocols normalized lowercase", c3.auth_protocol == "sha256")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
