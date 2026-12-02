"""Event log (SQLite) and persisted settings (JSON) under /data."""
import json
import os
import sqlite3
import threading
import time


class Events:
    """The event log. Writing it must never stop the watchdog: when the database can't be written (disk full,
    file locked), the line still goes to the container log, `failed` counts it and `broken` holds the reason
    until a write works again."""
    PRUNE_EVERY = 500

    def __init__(self, path, keep_days=180):
        self.path, self.keep_days = path, keep_days
        self.lock = threading.Lock()
        self.added = 0
        self.failed = 0           # lines that could not be written to the database
        self.broken = None        # why, while the latest write failed
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS events (ts REAL, level TEXT, wan TEXT, message TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS events_ts ON events (ts)")
        self.prune()

    def _db(self):
        return sqlite3.connect(self.path, timeout=10)

    def prune(self):
        """Drop events older than keep_days. Also done every PRUNE_EVERY lines, not only at start: a container
        that runs for months would otherwise never trim its log."""
        try:
            with self.lock, self._db() as db:
                db.execute("DELETE FROM events WHERE ts < ?", (time.time() - self.keep_days * 86400,))
        except (sqlite3.Error, OSError) as e:
            self.broken = f"{e.__class__.__name__}: {e}"

    def add(self, level, wan, message):
        """Returns the event's row id, or None when it could only be printed."""
        ts = time.time()
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))} [{level}] {message}", flush=True)
        try:
            with self.lock, self._db() as db:
                rowid = db.execute("INSERT INTO events VALUES (?, ?, ?, ?)", (ts, level, wan, message)).lastrowid
        except (sqlite3.Error, OSError) as e:
            self.failed += 1
            if not self.broken:
                print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))} [error] The event log can't be "
                      f"written ({e.__class__.__name__}: {e}); events only go to the container log until it can",
                      flush=True)
            self.broken = f"{e.__class__.__name__}: {e}"
            return None
        if self.broken:
            self.broken = None
            print(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [info] The event log can be written again "
                  f"({self.failed} line(s) so far only went to the container log)", flush=True)
        self.added += 1
        if self.added % self.PRUNE_EVERY == 0:
            self.prune()
        return rowid

    def set_level(self, rowids, level):
        """Re-label events already logged (e.g. errors that turned out to be a firmware upgrade)."""
        rowids = [r for r in rowids if r]
        if not rowids:
            return
        try:
            with self.lock, self._db() as db:
                db.executemany("UPDATE events SET level = ? WHERE rowid = ?", [(level, r) for r in rowids])
        except (sqlite3.Error, OSError) as e:
            self.broken = f"{e.__class__.__name__}: {e}"

    def recent(self, limit=500, wan=None, level=None):
        sql, args = "SELECT ts, level, wan, message FROM events WHERE 1=1", []
        if wan:
            sql += " AND wan = ?"
            args.append(wan)
        if level:
            sql += " AND level = ?"
            args.append(level)
        sql += " ORDER BY ts DESC LIMIT ?"
        args.append(limit)
        with self.lock, self._db() as db:
            return [dict(zip(("ts", "level", "wan", "message"), row)) for row in db.execute(sql, args)]


class Probes:
    """History of the internet probes (one row per probe result per WAN), for the Internet page."""

    def __init__(self, path, keep_days=30):
        self.path, self.keep_days = path, keep_days
        self.lock = threading.Lock()
        self.added = 0
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS probes (ts REAL, wan TEXT, verdict TEXT, sent INTEGER, "
                       "recv INTEGER, avg_ms REAL, exit_ip TEXT)")
            db.execute("CREATE INDEX IF NOT EXISTS probes_ts ON probes (ts)")
        self.prune()

    def _db(self):
        return sqlite3.connect(self.path, timeout=10)

    def prune(self):
        with self.lock, self._db() as db:
            db.execute("DELETE FROM probes WHERE ts < ?", (time.time() - self.keep_days * 86400,))

    def add(self, ts, wan, verdict, sent, recv, avg_ms, exit_ip):
        with self.lock, self._db() as db:
            db.execute("INSERT INTO probes VALUES (?, ?, ?, ?, ?, ?, ?)", (ts, wan, verdict, sent, recv, avg_ms, exit_ip))
        self.added += 1
        if self.added % 2000 == 0:          # about once a day per WAN at one result every 30 s
            self.prune()

    def recent(self, wan, since):
        """(count, avg_ms, loss_pct) for this WAN since `since` (epoch). avg is over replies only, None if none."""
        with self.lock, self._db() as db:
            n, avg, sent, recv = db.execute(
                "SELECT COUNT(*), AVG(CASE WHEN recv > 0 THEN avg_ms END), SUM(sent), SUM(recv) "
                "FROM probes WHERE wan = ? AND ts >= ?", (wan, since)).fetchone()
        loss = round(100 * (1 - (recv or 0) / sent), 1) if sent else None
        return n or 0, (round(avg, 1) if avg is not None else None), loss

    def hourly(self, wan, since):
        """[{hour, checks, sent, recv, loss, avg_ms, worst_ms, failed}] newest first (hour = epoch of its start)."""
        sql = ("SELECT CAST(ts / 3600 AS INTEGER) * 3600 AS hour, COUNT(*), SUM(sent), SUM(recv), AVG(avg_ms), "
               "MAX(avg_ms), SUM(verdict = 'fail') FROM probes WHERE wan = ? AND ts >= ? "
               "GROUP BY hour ORDER BY hour DESC")
        with self.lock, self._db() as db:
            rows = db.execute(sql, (wan, since)).fetchall()
        out = []
        for hour, checks, sent, recv, avg, worst, failed in rows:
            out.append({"hour": hour, "checks": checks, "sent": sent or 0, "recv": recv or 0,
                        "loss": round(100 * (1 - (recv or 0) / sent), 1) if sent else None,
                        "avg_ms": round(avg, 1) if avg is not None else None,
                        "worst_ms": round(worst, 1) if worst is not None else None, "failed": failed or 0})
        return out


class Settings:
    def __init__(self, path, defaults):
        self.path = path
        self.lock = threading.Lock()
        self.data = dict(defaults)
        if os.path.exists(path):
            with open(path) as f:
                self.data.update(json.load(f))

    def get(self, key):
        return self.data.get(key)

    def set(self, **values):
        with self.lock:
            self.data.update(values)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)


WAN_KEY_EXTRA = ("vpn",)


def wan_label_map(speed_db, current):
    """{name: wan id} for every name a WAN has had: today's names ({wan: label}) plus the names saved with past speed
    tests. A name used by two WANs is left out (it can't be mapped safely)."""
    pairs = {(v, k) for k, v in current.items() if v}
    if speed_db and os.path.exists(speed_db):
        with sqlite3.connect(speed_db, timeout=10) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='speedtests'").fetchone():
                pairs |= {(label, key) for label, key in
                          db.execute("SELECT DISTINCT label, wan FROM speedtests WHERE label IS NOT NULL")
                          if key in current}
    out, bad = {}, set()
    for label, key in pairs:
        if label in out and out[label] != key:
            bad.add(label)
        out[label] = key
    return {k: v for k, v in out.items() if k not in bad}


def migrate_wan_keys(paths, wan_keys, labels):
    """v3.12: rows whose `wan` column holds a WAN's name (e.g. "T-Mobile") instead of its id get the id, in every
    table of these databases that has a `wan` column. Only names in `labels` ({name: id}) are touched; ids, "vpn"
    and NULL are left alone. No schema change; running it again does nothing. Returns {"file.db/table": rows}."""
    keys = set(wan_keys) | set(WAN_KEY_EXTRA)
    labels = {k: v for k, v in labels.items() if k not in keys and v in wan_keys}
    moved = {}
    if not labels:
        return moved
    for path in paths:
        if not os.path.exists(path):
            continue
        with sqlite3.connect(path, timeout=10) as db:
            tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            for t in tables:
                if "wan" not in [c[1] for c in db.execute(f'PRAGMA table_info("{t}")')]:
                    continue
                for label, key in labels.items():
                    n = db.execute(f'UPDATE "{t}" SET wan = ? WHERE wan = ?', (key, label)).rowcount
                    if n:
                        name = f"{os.path.basename(path)}/{t}"
                        moved[name] = moved.get(name, 0) + n
    return moved
