# Throughput history for the Throughput chart's time ranges (owner, 30 Nov
# 2026: pick 2 min to 24 h). The browser keeps only the last few minutes,
# one sample a second, and loses them on reload, so the server keeps:
#   10-second buckets for the last hour, 60-second buckets for 24 hours,
# each with the average and the peak download and upload per WAN and for
# all WANs together (wan = "all"), in its own SQLite file next to the
# other databases in /data (never the flow databases: no lock contention).
# The live stream adds samples in memory (throughput_note, no disk work);
# throughput_history_worker writes closed buckets every 10 s.

import os
import sqlite3
import threading
import time

from core import app

THROUGHPUT_DATABASE = os.environ.get("FIREWALLA_THROUGHPUT_DB", "/data/throughput.db")
THROUGHPUT_STEPS = {10: 3600, 60: 86400}   # bucket seconds -> kept for seconds
THROUGHPUT_FLUSH_SECONDS = 10
THROUGHPUT_CLEANUP_SECONDS = 600
THROUGHPUT_POINTS = 360                    # about this many points per chart

throughput_lock = threading.Lock()
throughput_open = {}       # 10-s bucket start -> {wan: [rx_sum, tx_sum, rx_peak, tx_peak, samples]}
throughput_errors = {"last": None, "at": None}


def throughput_connection(path=None):
    connection = sqlite3.connect(path or THROUGHPUT_DATABASE, timeout=15)
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=NORMAL")
    connection.execute("PRAGMA busy_timeout=15000")
    return connection


def initialize_throughput(path=None):
    with throughput_connection(path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS throughput (
                step INTEGER NOT NULL, t INTEGER NOT NULL, wan TEXT NOT NULL,
                rx_sum REAL NOT NULL, tx_sum REAL NOT NULL,
                rx_peak REAL NOT NULL, tx_peak REAL NOT NULL,
                samples INTEGER NOT NULL,
                PRIMARY KEY (step, t, wan))""")


def throughput_note(interfaces, now=None):
    """One live-stream reading: add the WANs' rates to this 10-s bucket.
    In memory only, so the live stream never waits on the disk."""
    now = now or time.time()
    wans = [i for i in interfaces or [] if i.get("network_type") == "wan" and i.get("name")]
    if not wans:
        return
    start = int(now // 10 * 10)
    with throughput_lock:
        bucket = throughput_open.setdefault(start, {})
        total_rx = total_tx = 0.0
        for i in wans:
            rx, tx = float(i.get("rx_mbps") or 0), float(i.get("tx_mbps") or 0)
            total_rx += rx
            total_tx += tx
            _add(bucket, i["name"], rx, tx)
        _add(bucket, "all", total_rx, total_tx)


def _add(bucket, wan, rx, tx):
    b = bucket.setdefault(wan, [0.0, 0.0, 0.0, 0.0, 0])
    b[0] += rx
    b[1] += tx
    b[2] = max(b[2], rx)
    b[3] = max(b[3], tx)
    b[4] += 1


def throughput_flush(now=None, path=None, everything=False):
    """Writes the closed 10-s buckets (all of them if everything) as 10-s
    rows and adds them into their 60-s rows. Returns the rows written."""
    now = now or time.time()
    current = int(now // 10 * 10)
    with throughput_lock:
        closed = {s: b for s, b in throughput_open.items() if everything or s < current}
        for s in closed:
            del throughput_open[s]
    if not closed:
        return 0
    rows = []
    for start, bucket in closed.items():
        for wan, (rx_sum, tx_sum, rx_peak, tx_peak, samples) in bucket.items():
            for step in THROUGHPUT_STEPS:
                rows.append((step, start // step * step, wan, rx_sum, tx_sum, rx_peak, tx_peak, samples))
    try:
        with throughput_connection(path) as connection:
            connection.executemany("""
                INSERT INTO throughput (step, t, wan, rx_sum, tx_sum, rx_peak, tx_peak, samples)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (step, t, wan) DO UPDATE SET
                    rx_sum = rx_sum + excluded.rx_sum, tx_sum = tx_sum + excluded.tx_sum,
                    rx_peak = MAX(rx_peak, excluded.rx_peak), tx_peak = MAX(tx_peak, excluded.tx_peak),
                    samples = samples + excluded.samples""", rows)
    except Exception:
        # Put them back (merged) so the next flush tries again.
        with throughput_lock:
            for start, bucket in closed.items():
                into = throughput_open.setdefault(start, {})
                for wan, (rx_sum, tx_sum, rx_peak, tx_peak, samples) in bucket.items():
                    b = into.setdefault(wan, [0.0, 0.0, 0.0, 0.0, 0])
                    b[0] += rx_sum
                    b[1] += tx_sum
                    b[2] = max(b[2], rx_peak)
                    b[3] = max(b[3], tx_peak)
                    b[4] += samples
            # A database that stays broken must not grow memory forever: an hour at most.
            for s in [s for s in throughput_open if s < current - 3600]:
                del throughput_open[s]
        raise
    return len(rows)


def throughput_cleanup(now=None, path=None):
    now = now or time.time()
    with throughput_connection(path) as connection:
        for step, keep in THROUGHPUT_STEPS.items():
            connection.execute("DELETE FROM throughput WHERE step = ? AND t < ?", (step, int(now - keep - step)))


def throughput_history_worker():
    """Creates the table, then writes closed buckets every 10 s and trims
    old rows every 10 minutes. Errors are logged and never stop the live
    stream (it only touches memory)."""
    ready = False
    cleaned = 0.0
    while True:
        try:
            if not ready:
                initialize_throughput()
                ready = True
            throughput_flush()
            if time.time() - cleaned >= THROUGHPUT_CLEANUP_SECONDS:
                throughput_cleanup()
                cleaned = time.time()
            throughput_errors["last"] = None
        except Exception as exc:
            throughput_errors.update(last=str(exc), at=time.time())
            print("Throughput history error:", exc)
        time.sleep(THROUGHPUT_FLUSH_SECONDS)


def throughput_history(minutes, now=None, path=None):
    """{minutes, step, samples: [{t, total: {rx, tx, rx_peak, tx_peak},
    wans: {name: {...}}}]}, oldest first. Up to an hour: 10-s rows; longer:
    60-s rows grouped to keep about THROUGHPUT_POINTS points. Rates are
    sample-weighted averages; peaks the highest single reading."""
    now = now or time.time()
    minutes = max(1, min(int(minutes), 1440))
    seconds = minutes * 60
    source = 10 if seconds <= 3600 else 60
    step = source
    while seconds / step > THROUGHPUT_POINTS:
        step += source
    since = int((now - seconds) // step * step)
    with throughput_connection(path) as connection:
        rows = connection.execute("""
            SELECT (t / ?) * ? AS slot, wan, SUM(rx_sum), SUM(tx_sum), MAX(rx_peak), MAX(tx_peak), SUM(samples)
            FROM throughput WHERE step = ? AND t >= ?
            GROUP BY slot, wan ORDER BY slot""", (step, step, source, since)).fetchall()
    slots = {}
    for slot, wan, rx_sum, tx_sum, rx_peak, tx_peak, samples in rows:
        if not samples:
            continue
        entry = slots.setdefault(slot, {"t": slot, "total": None, "wans": {}})
        value = {"rx": round(rx_sum / samples, 3), "tx": round(tx_sum / samples, 3),
                 "rx_peak": round(rx_peak, 3), "tx_peak": round(tx_peak, 3)}
        if wan == "all":
            entry["total"] = value
        else:
            entry["wans"][wan] = value
    samples = [e for e in slots.values() if e["total"]]
    return {"minutes": minutes, "step": step, "samples": samples}


@app.get("/api/throughput-history")
def api_throughput_history(minutes: int = 60):
    try:
        result = throughput_history(minutes)
    except Exception as exc:
        return {"minutes": minutes, "step": None, "samples": [], "error": str(exc)}
    result["error"] = throughput_errors["last"]
    return result
