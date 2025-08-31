# monitor.py — AsyncSniffer + SQLite persistence + SSE event bus
import os, time, csv, json, queue, sqlite3, threading, subprocess
from collections import deque, defaultdict
from datetime import datetime

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
os.makedirs(DATA_DIR, exist_ok=True)

# ---------- Scapy import (simple & robust) ----------
HAS_SCAPY = False
iface = None
try:
    from scapy.all import AsyncSniffer, IP, conf
    HAS_SCAPY = True
    iface = conf.iface
except Exception:
    HAS_SCAPY = False
    iface = None

IGNORE_LOOPBACK = True                    # hide 127.x.x.x always
RETENTION_SEC   = 24 * 3600               # keep ~24h in SQLite

def _now() -> int: return int(time.time())
def _ts_iso(ts: int) -> str:
    try: return datetime.fromtimestamp(ts).isoformat(" ", "seconds")
    except Exception: return str(ts)

# ---------- Tiny pub/sub bus for SSE ----------
class EventBus:
    def __init__(self): self._subs = []; self._lock = threading.Lock()
    def subscribe(self, maxsize=512):
        q = queue.Queue(maxsize=maxsize)
        with self._lock: self._subs.append(q)
        return q
    def unsubscribe(self, q):
        with self._lock:
            try: self._subs.remove(q)
            except ValueError: pass
    def publish(self, payload: dict):
        with self._lock:
            dead = []
            for q in list(self._subs):
                try: q.put_nowait(payload)
                except queue.Full: dead.append(q)
            for q in dead:
                try: self._subs.remove(q)
                except ValueError: pass

# ---------- SQLite wrapper ----------
class DB:
    def __init__(self, path="monitor.db"):
        self.path = path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self._init()

    def _init(self):
        with self.conn:
            self.conn.execute("""
              CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time INTEGER NOT NULL,
                src  TEXT NOT NULL,
                dst  TEXT,
                proto TEXT
              )""")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON events(time)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_src  ON events(src)")
            self.conn.execute("""
              CREATE TABLE IF NOT EXISTS alerts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time  INTEGER NOT NULL,
                ip    TEXT NOT NULL,
                count INTEGER,
                rule  TEXT
              )""")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(time)")

    def add_event(self, ts, src, dst, proto):
        with self.lock, self.conn:
            self.conn.execute("INSERT INTO events(time,src,dst,proto) VALUES(?,?,?,?)",
                              (ts, src, dst, proto or ""))
    def add_alert(self, ts, ip, count, rule):
        with self.lock, self.conn:
            self.conn.execute("INSERT INTO alerts(time,ip,count,rule) VALUES(?,?,?,?)",
                              (ts, ip, count, rule or ""))

    def retention(self):
        cutoff = _now() - RETENTION_SEC
        with self.lock, self.conn:
            self.conn.execute("DELETE FROM events WHERE time < ?", (cutoff,))
            self.conn.execute("DELETE FROM alerts WHERE time < ?", (cutoff,))

    def stats(self, range_sec: int = 600, step_sec: int = 5):
        """Return time-series + summary for the last `range_sec` seconds."""
        now = _now()
        start = now - int(range_sec) + 1
        step = max(1, int(step_sec))

        # how many buckets (e.g. 600s / 5s = 120 buckets)
        bucket_count = (range_sec + step - 1) // step
        series = [0] * bucket_count
        total = 0
        distinct = set()

        with self.lock:
            cur = self.conn.cursor()
            # pull events in the window
            cur.execute(
                "SELECT time, src FROM events WHERE time >= ?",
                (start,),
            )
            for t, src in cur.fetchall():
                # bucket index clamped into [0, bucket_count-1]
                idx = (int(t) - start) // step
                if 0 <= idx < bucket_count:
                    series[idx] += 1
                total += 1
                if src:
                    distinct.add(src)

            # active alerts in window
            cur.execute(
                "SELECT COUNT(*) FROM alerts WHERE time >= ?",
                (start,),
            )
            alerts_count = cur.fetchone()[0] or 0

        # convert series to [{t, count}, ...] where t is bucket start (epoch sec)
        series_out = [
            {"t": start + i * step, "count": series[i]} for i in range(bucket_count)
        ]

        return {
            "series": series_out,
            "total": total,
            "distinct_ips": len(distinct),
            "alerts_count": alerts_count,
        }


    def recent_events(self, limit=200, since=600):
        """Return newest-first events from the last `since` seconds."""
        start = _now() - int(since)
        with self.lock:
            cur = self.conn.cursor()
            cur.execute(
                """
                SELECT time, src, dst, proto
                FROM events
                WHERE time >= ?
                ORDER BY time DESC
                LIMIT ?
                """,
                (start, int(limit)),
            )
            rows = cur.fetchall()

        return [
            {"time": t, "src": s, "dst": d or "", "proto": p or ""}
            for (t, s, d, p) in rows
        ]


        with self.lock:
            cur = self.conn.cursor()
            cur.execute("SELECT time, src, proto FROM events WHERE time >= ? ORDER BY time ASC", (start,))
            rows = cur.fetchall()

            # protocol mix
            cur.execute("SELECT proto, COUNT(*) FROM events WHERE time >= ? GROUP BY proto", (start,))
            protos = [{"proto": p or "", "count": c} for (p, c) in cur.fetchall()]

            # top talkers
            cur.execute("""SELECT src, COUNT(*) as c, MAX(time) as last
                           FROM events WHERE time >= ? GROUP BY src ORDER BY c DESC LIMIT 5""", (start,))
            top = [{"src": s, "count": c, "last": last} for (s, c, last) in cur.fetchall()]

            # distinct + totals
            cur.execute("SELECT COUNT(DISTINCT src) FROM events WHERE time >= ?", (start,))
            distinct = cur.fetchone()[0] or 0
            total = len(rows)

            # alert count in window
            cur.execute("SELECT COUNT(*) FROM alerts WHERE time >= ?", (start,))
            alert_count = cur.fetchone()[0] or 0

        # bucketize in Python (portable)
        for (ts, _src, _proto) in rows:
            if ts < start or ts > now: continue
            idx = (ts - start) // step
            if 0 <= idx < bucket_count: series[idx] += 1

        # emit series as [{t, count}]
        points = [{"t": start + i * step, "count": series[i]} for i in range(bucket_count)]

        return {
            "window_sec": range_sec,
            "step_sec": step,
            "series": points,
            "total": total,
            "distinct_ips": distinct,
            "alerts_count": alert_count,
            "protocols": protos,
            "top_talkers": top,
            "now": now
        }

class Monitor:
    def __init__(self):
        # runtime
        self.running = False
        self.sniffer = None
        self.tail_thread = None
        self.lock = threading.Lock()

        # config
        self.threshold = 50
        self.window = 60
        self.autoblock = False

        # state (for UI lists)
        self.hits = defaultdict(lambda: deque())
        self.last_alert_at = {}
        self.alerts = deque(maxlen=2000)
        self.logs = deque(maxlen=5000)
        self.blocked = set()

        # infra
        self.iface = os.getenv("MONITOR_IFACE", "") or iface
        self.csv_path = os.path.join(DATA_DIR, "network_traffic.log")
        self.db = DB(os.path.join(DATA_DIR, "monitor.db"))
        self.bus = EventBus()

        if HAS_SCAPY:
            print("[+] Scapy available.")
            print(f"[i] Using interface: {self.iface or '(auto)'}")
        else:
            print("[!] Scapy NOT available; will use file-tail fallback.")

    # -------- public API used by app.py --------
    def start(self, threshold=50, window=60, autoblock=False):
        with self.lock:
            if self.running: return True
            self.threshold = int(threshold)
            self.window = int(window)
            self.autoblock = bool(autoblock)
            self.running = True

        # start capture
        if HAS_SCAPY:
            try:
                self._start_sniffer()
            except Exception as e:
                print(f"[!] Sniffer failed: {e}. Falling back to access.log.")
                self._start_tail()
        else:
            self._start_tail()

        # background retention cleaner
        threading.Thread(target=self._retention_loop, daemon=True).start()
        return True

    def stop(self):
        with self.lock:
            self.running = False
            if self.sniffer:
                try: self.sniffer.stop(); print("[*] Async sniffer stopped")
                except Exception as e: print("[!] sniffer.stop() error:", e)
                finally: self.sniffer = None
        return True

    def get_alerts(self):
        with self.lock: return list(self.alerts)
    def get_logs(self):
        with self.lock: return list(self.logs)

    def get_stats(self, rng=600, step=5):
        return self.db.stats(rng, step)

    def block_ip(self, ip):
        try:
            if os.name == "nt":
                rule = f"Block {ip} (NetworkMonitor)"
                for dir_ in ("in", "out"):
                    subprocess.run(["netsh","advfirewall","firewall","add","rule",
                                    "name="+rule,"dir="+dir_,"action=block","remoteip="+ip],
                                    check=False, capture_output=True)
            self.blocked.add(ip)
            return True
        except Exception as e:
            print("[!] block_ip failed:", e); return False

    # -------- internals --------
    def _start_sniffer(self):
        if not self.iface: self.iface = iface
        if not self.iface: raise RuntimeError("No interface. Set MONITOR_IFACE=Wi-Fi or \\Device\\NPF_{GUID}")
        print(f"[*] Starting AsyncSniffer on: {self.iface}")
        self.sniffer = AsyncSniffer(iface=self.iface, prn=self._handle_pkt, store=False)
        self.sniffer.start()

    def _start_tail(self):
        path = os.path.join(DATA_DIR, "access.log")
        print(f"[*] Tailing file: {path}")
        self.tail_thread = threading.Thread(target=self._tail_log_loop, args=(path,), daemon=True)
        self.tail_thread.start()

    def _retention_loop(self):
        while self.running:
            try: self.db.retention()
            except Exception: pass
            time.sleep(60)

    def _handle_pkt(self, pkt):
        if not self.running: return
        try:
            if IP in pkt:
                src = pkt[IP].src; dst = pkt[IP].dst
                if IGNORE_LOOPBACK and (src.startswith("127.") or dst.startswith("127.")): return
                proto = str(getattr(pkt, "proto", "") or "")
                self._record_event(src=src, dst=dst, proto=proto)
        except Exception: pass

    def _tail_log_loop(self, path):
        try: open(path, "a", encoding="utf-8").close()
        except Exception: pass
        try:
            with open(path, "r", encoding="utf-8") as fh:
                fh.seek(0, os.SEEK_END)
                while self.running:
                    line = fh.readline()
                    if not line: time.sleep(0.2); continue
                    parts = [p.strip() for p in line.strip().split("|")]
                    if len(parts) >= 2:
                        try: ts = int(parts[0])
                        except Exception: ts = _now()
                        ip = parts[1]; proto = parts[2] if len(parts) > 2 else ""; path_ = parts[3] if len(parts) > 3 else ""
                        self._record_event(src=ip, dst="", proto=proto, path=path_, ts_override=ts)
        except Exception as e:
            print("[!] tail loop error:", e)

    def _record_event(self, src, dst="", proto="", path="", ts_override=None):
        ts = ts_override if ts_override is not None else _now()
        entry = {"time": ts, "src": src, "dst": dst, "proto": proto, "path": path, "count": 1}

        # in-memory log list
        with self.lock:
            self.logs.append(entry)
            dq = self.hits[src]; dq.append(ts)
            cutoff = ts - self.window
            while dq and dq[0] < cutoff: dq.popleft()
            count = len(dq)

            # csv best-effort
            try:
                newfile = not os.path.exists(self.csv_path)
                with open(self.csv_path, "a", newline="", encoding="utf-8") as fh:
                    w = csv.writer(fh)
                    if newfile: w.writerow(["timestamp","iso","src","dst","proto","path"])
                    w.writerow([ts, _ts_iso(ts), src, dst, proto, path])
            except Exception: pass

        # persist + stream (no lock needed)
        try: self.db.add_event(ts, src, dst, proto)
        except Exception: pass
        self.bus.publish({"type":"log", "data":entry})

        # alerting
        if count >= self.threshold:
            last = self.last_alert_at.get(src, 0)
            if ts - last >= self.window:
                alert = {"ip": src, "time": ts, "count": count, "msg": f"High request rate (≥{self.threshold}/ {self.window}s)"}
                with self.lock:
                    self.alerts.append(alert); self.last_alert_at[src] = ts
                try: self.db.add_alert(ts, src, count, "rate")
                except Exception: pass
                self.bus.publish({"type":"alert", "data":alert})
