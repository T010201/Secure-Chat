"""server/relay.py — слепой ретранслятор. Ключей не имеет."""
import sqlite3, time
from contextlib import contextmanager


class RelayServer:
    def __init__(self, db_path: str = "relay.db"):
        self.db_path = db_path
        self._init()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init(self):
        with self._conn() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS bundles (
                    user_id TEXT PRIMARY KEY,
                    payload BLOB NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recipient TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_msg_recip ON messages(recipient, id);
            """)

    def publish_bundle(self, user_id, bundle: bytes):
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO bundles(user_id,payload,updated_at) VALUES (?,?,?)",
                      (user_id, bundle, time.time()))

    def heartbeat(self, user_id):
        """Обновляет время последней активности пользователя."""
        with self._conn() as c:
            c.execute("UPDATE bundles SET updated_at = ? WHERE user_id = ?", (time.time(), user_id))

    def fetch_bundle(self, user_id):
        with self._conn() as c:
            row = c.execute("SELECT payload FROM bundles WHERE user_id=?", (user_id,)).fetchone()
            return row[0] if row else None

    def deliver(self, wire_bytes: bytes):
        from client.messenger import WireMessage
        msg = WireMessage.deserialize(wire_bytes)
        with self._conn() as c:
            c.execute("INSERT INTO messages(recipient,sender,payload,created_at) VALUES (?,?,?,?)",
                      (msg.recipient, msg.sender, wire_bytes, time.time()))

    def fetch(self, user_id):
        """Забрать все сообщения и удалить их из очереди."""
        with self._conn() as c:
            rows = c.execute("SELECT id,payload FROM messages WHERE recipient=? ORDER BY id",
                             (user_id,)).fetchall()
            if rows:
                c.executemany("DELETE FROM messages WHERE id=?", [(r[0],) for r in rows])
            return [r[1] for r in rows]

    def stats(self):
        """Статистика: всего, онлайн (активность < 10 сек), в очереди."""
        now = time.time()
        with self._conn() as c:
            total = c.execute("SELECT COUNT(*) FROM bundles").fetchone()[0]
            online = c.execute("SELECT COUNT(*) FROM bundles WHERE updated_at > ?", (now - 10,)).fetchone()[0]
            pending = c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        return {"total": total, "online": online, "pending": pending}

    def clear_db(self):
        """Полностью очищает базу данных (для тестов)."""
        with self._conn() as c:
            c.executescript("DELETE FROM bundles; DELETE FROM messages;")
