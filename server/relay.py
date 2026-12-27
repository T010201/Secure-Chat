"""server/relay.py — недоверенный релей на SQLite (общий для всех сессий)."""
import sqlite3, json, time, os, threading

DB_PATH = "/tmp/relay.db"
_lock = threading.Lock()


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
        with _lock, self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO bundles(username, bundle, ts) VALUES (?,?,?)",
                (username, json.dumps(bundle), time.time()),
            )
            conn.commit()

    def fetch_bundle(self, username: str):
        with self._conn() as conn:
            row = conn.execute(
                "SELECT bundle FROM bundles WHERE username=?", (username,)
            ).fetchone()
        return json.loads(row[0]) if row else None

    # ---------- сообщения ----------
    def deliver(self, raw: str):
        """raw — сериализованный WireMessage (JSON-строка)."""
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
                    f"DELETE FROM messages WHERE id IN ({','.join('?' * len(ids))})", ids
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
