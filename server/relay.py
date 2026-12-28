"""server/relay.py — релей на SQLite (файл рядом с проектом) + авто-миграция схемы."""
import sqlite3, json, time, os, threading, base64

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "relay.db")
_lock = threading.Lock()


def _to_json_safe(obj):
    if isinstance(obj, bytes):
        return {"__b64__": base64.b64encode(obj).decode("ascii")}
    if isinstance(obj, dict):
        return {k: _to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_json_safe(v) for v in obj]
    return obj


def _from_json_safe(obj):
    if isinstance(obj, dict):
        if set(obj.keys()) == {"__b64__"}:
            return base64.b64decode(obj["__b64__"])
        return {k: _from_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_from_json_safe(v) for v in obj]
    return obj


class RelayServer:
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self):
        try:
            with _lock, self._conn() as conn:
                # Если таблица bundles старая (без username) — дропаем всё
                cur = conn.execute("PRAGMA table_info(bundles)")
                cols = [row[1] for row in cur.fetchall()]
                if cols and "username" not in cols:
                    conn.execute("DROP TABLE IF EXISTS bundles")
                    conn.execute("DROP TABLE IF EXISTS messages")
                    conn.execute("DROP TABLE IF EXISTS heartbeats")
                    conn.commit()

                conn.execute("""CREATE TABLE IF NOT EXISTS bundles (
                    username TEXT PRIMARY KEY,
                    bundle   TEXT NOT NULL,
                    ts       REAL NOT NULL
                )""")
                conn.execute("""CREATE TABLE IF NOT EXISTS messages (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient TEXT NOT NULL,
                    payload   TEXT NOT NULL,
                    ts        REAL NOT NULL
                )""")
                conn.execute("""CREATE TABLE IF NOT EXISTS heartbeats (
                    username TEXT PRIMARY KEY,
                    ts       REAL NOT NULL
                )""")
                conn.commit()
        except Exception as e:
            print(f"DB init error: {e}")
            raise

    # ---------- bundles ----------
    def publish_bundle(self, username: str, bundle: dict):
        safe = _to_json_safe(bundle)
        with _lock, self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO bundles(username, bundle, ts) VALUES (?,?,?)",
                (username, json.dumps(safe), time.time()),
            )
            conn.commit()

    def fetch_bundle(self, username: str):
        with self._conn() as conn:
            row = conn.execute(
                "SELECT bundle FROM bundles WHERE username=?", (username,)
            ).fetchone()
        if not row:
            return None
        return _from_json_safe(json.loads(row[0]))

    # ---------- messages ----------
    def deliver(self, raw: str):
        try:
            data = json.loads(raw)
            recipient = data.get("to") or data.get("recipient")
        except Exception:
            recipient = None
        if not recipient:
            raise ValueError("WireMessage без получателя")
        with _lock, self._conn() as conn:
            conn.execute(
                "INSERT INTO messages(recipient, payload, ts) VALUES (?,?,?)",
                (recipient, raw, time.time()),
            )
            conn.commit()

    def fetch(self, username: str):
        with _lock, self._conn() as conn:
            rows = conn.execute(
                "SELECT id, payload FROM messages WHERE recipient=? ORDER BY id",
                (username,),
            ).fetchall()
            if rows:
                ids = [r[0] for r in rows]
                conn.execute(
                    f"DELETE FROM messages WHERE id IN ({','.join('?' * len(ids))})",
                    ids,
                )
                conn.commit()
        return [r[1] for r in rows]

    # ---------- heartbeat / stats ----------
    def heartbeat(self, username: str):
        with _lock, self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO heartbeats(username, ts) VALUES (?,?)",
                (username, time.time()),
            )
            conn.commit()

    def is_online(self, username: str) -> bool:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT ts FROM heartbeats WHERE username=?", (username,)
            ).fetchone()
        return bool(row and time.time() - row[0] < 30)

    def stats(self):
        now = time.time()
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM bundles").fetchone()[0]
            online = conn.execute(
                "SELECT COUNT(*) FROM heartbeats WHERE ts > ?", (now - 30,)
            ).fetchone()[0]
        return {"total": total, "online": online}

    def clear_db(self):
        with _lock, self._conn() as conn:
            conn.execute("DELETE FROM bundles")
            conn.execute("DELETE FROM messages")
            conn.execute("DELETE FROM heartbeats")
            conn.commit()
