"""SQLite store for FortiGate devices and per-poll bandwidth samples."""

import sqlite3
import threading

SECRET_FIELDS = ("community", "auth_key", "priv_key")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL DEFAULT 161,
    version       TEXT NOT NULL DEFAULT '2c',
    community     TEXT,
    sec_name      TEXT,
    auth_protocol TEXT NOT NULL DEFAULT 'sha',
    auth_key      TEXT,
    priv_protocol TEXT NOT NULL DEFAULT 'aes',
    priv_key      TEXT
);
CREATE TABLE IF NOT EXISTS samples (
    device_id INTEGER NOT NULL DEFAULT 0,
    tunnel    TEXT NOT NULL,
    ts        REAL NOT NULL,
    status    TEXT NOT NULL,
    in_bps    REAL NOT NULL,
    out_bps   REAL NOT NULL,
    d_in      INTEGER NOT NULL,
    d_out     INTEGER NOT NULL
);
"""

# Created after migration: the device_id index can't exist until legacy
# tables (pre-multi-device) have gained the column.
INDEXES = """
CREATE INDEX IF NOT EXISTS idx_samples_dev_tunnel_ts ON samples(device_id, tunnel, ts);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
"""


class Storage:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        with self._conn() as conn:
            # Must run before CREATE TABLE IF NOT EXISTS, which would be a
            # no-op against a surviving REST-era devices table.
            migrated = self._migrate_rest_devices(conn)
            conn.executescript(SCHEMA)
            if migrated:
                # Carry over identity only. REST tokens are useless for SNMP,
                # so each device needs its SNMP credentials re-entered; until
                # then polling reports a clear error in the UI.
                conn.execute(
                    "INSERT INTO devices (id, name, host)"
                    " SELECT id, name, host FROM devices_rest_backup"
                )
            # Migrate databases created before multi-device support.
            cols = [r[1] for r in conn.execute("PRAGMA table_info(samples)")]
            if "device_id" not in cols:
                conn.execute(
                    "ALTER TABLE samples ADD COLUMN device_id INTEGER NOT NULL DEFAULT 0"
                )
            conn.executescript(INDEXES)

    @staticmethod
    def _migrate_rest_devices(conn):
        """Rename a REST-era devices table aside. Returns True if it did.

        Non-destructive: the old rows (including tokens) stay in
        devices_rest_backup rather than being dropped.
        """
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "devices" not in tables or "devices_rest_backup" in tables:
            return False
        cols = [r[1] for r in conn.execute("PRAGMA table_info(devices)")]
        if "token" not in cols:
            return False
        conn.execute("ALTER TABLE devices RENAME TO devices_rest_backup")
        return True

    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    # ---- devices -------------------------------------------------------

    @staticmethod
    def _strip_secrets(device):
        for field in SECRET_FIELDS:
            device.pop(field, None)
        return device

    def list_devices(self, include_secrets=False):
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY name").fetchall()
        devices = [dict(r) for r in rows]
        if not include_secrets:
            devices = [self._strip_secrets(d) for d in devices]
        return devices

    def get_device(self, device_id, include_secrets=False):
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE id = ?", (device_id,)
            ).fetchone()
        if row is None:
            return None
        device = dict(row)
        return device if include_secrets else self._strip_secrets(device)

    def add_device(self, name, host, port, version, community, sec_name,
                   auth_protocol, auth_key, priv_protocol, priv_key):
        with self.lock, self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO devices (name, host, port, version, community,"
                " sec_name, auth_protocol, auth_key, priv_protocol, priv_key)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (name, host, int(port or 161), version, community, sec_name,
                 auth_protocol, auth_key, priv_protocol, priv_key),
            )
            return cur.lastrowid

    def update_device(self, device_id, name, host, port, version, community,
                      sec_name, auth_protocol, auth_key, priv_protocol, priv_key):
        """A secret (community/auth_key/priv_key) of None keeps the stored value."""
        sets = ["name=?", "host=?", "port=?", "version=?", "sec_name=?",
                "auth_protocol=?", "priv_protocol=?"]
        params = [name, host, int(port or 161), version, sec_name,
                  auth_protocol, priv_protocol]
        for column, value in (("community", community), ("auth_key", auth_key),
                              ("priv_key", priv_key)):
            if value is not None:
                sets.append(f"{column}=?")
                params.append(value)
        params.append(device_id)
        with self.lock, self._conn() as conn:
            conn.execute(
                f"UPDATE devices SET {', '.join(sets)} WHERE id=?", params
            )

    def delete_device(self, device_id):
        with self.lock, self._conn() as conn:
            conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            conn.execute("DELETE FROM samples WHERE device_id = ?", (device_id,))

    # ---- samples -------------------------------------------------------

    def insert_samples(self, rows):
        """rows: iterable of
        (device_id, tunnel, ts, status, in_bps, out_bps, d_in, d_out)."""
        if not rows:
            return
        with self.lock, self._conn() as conn:
            conn.executemany(
                "INSERT INTO samples"
                " (device_id, tunnel, ts, status, in_bps, out_bps, d_in, d_out)"
                " VALUES (?,?,?,?,?,?,?,?)",
                rows,
            )

    def history(self, device_id, tunnel, since):
        with self._conn() as conn:
            cur = conn.execute(
                "SELECT ts, in_bps, out_bps, status FROM samples"
                " WHERE device_id = ? AND tunnel = ? AND ts >= ? ORDER BY ts",
                (device_id, tunnel, since),
            )
            return [dict(r) for r in cur.fetchall()]

    def overview(self, device_id, since):
        """Total bandwidth across all tunnels of a device, per poll tick.
        Samples from the same poll share a timestamp, so grouping by ts
        sums across tunnels at each point in time."""
        with self._conn() as conn:
            cur = conn.execute(
                "SELECT ts, SUM(in_bps) AS in_bps, SUM(out_bps) AS out_bps"
                " FROM samples WHERE device_id = ? AND ts >= ?"
                " GROUP BY ts ORDER BY ts",
                (device_id, since),
            )
            return [dict(r) for r in cur.fetchall()]

    def report(self, device_id, since, tunnel=None):
        """Per-tunnel aggregates over the window: avg/peak rates, totals,
        and availability (fraction of samples where the tunnel was up).
        tunnel=None covers all tunnels; a name restricts to that tunnel."""
        where = "device_id = ? AND ts >= ?"
        params = [device_id, since]
        if tunnel:
            where += " AND tunnel = ?"
            params.append(tunnel)
        with self._conn() as conn:
            cur = conn.execute(
                f"""
                SELECT tunnel,
                       COUNT(*)     AS samples,
                       AVG(in_bps)  AS avg_in_bps,
                       MAX(in_bps)  AS peak_in_bps,
                       AVG(out_bps) AS avg_out_bps,
                       MAX(out_bps) AS peak_out_bps,
                       SUM(d_in)    AS total_in_bytes,
                       SUM(d_out)   AS total_out_bytes,
                       AVG(CASE WHEN status = 'up' THEN 1.0 ELSE 0.0 END)
                                    AS availability
                FROM samples
                WHERE {where}
                GROUP BY tunnel
                ORDER BY tunnel
                """,
                params,
            )
            return [dict(r) for r in cur.fetchall()]

    def prune(self, before):
        with self.lock, self._conn() as conn:
            conn.execute("DELETE FROM samples WHERE ts < ?", (before,))
