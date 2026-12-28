"""server/relay.py — релей через Supabase REST API."""
import os, json, time, base64
import urllib.request, urllib.error

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "")


def _headers():
    return {
        "apikey": SUPABASE_KEY,
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }


def _req(method, path, body=None):
    url = f"{SUPABASE_URL}/rest/v1/{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=_headers(), method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Supabase {e.code}: {e.read().decode()}")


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
    def __init__(self, *args, **kwargs):
        if not SUPABASE_URL or not SUPABASE_KEY:
            raise RuntimeError("SUPABASE_URL / SUPABASE_KEY не заданы")

    def publish_bundle(self, username, bundle):
        safe = _to_json_safe(bundle)
        _req("POST", "bundles?on_conflict=username", {
            "username": username, "bundle": safe, "ts": int(time.time()),
        })

    def fetch_bundle(self, username):
        rows = _req("GET", f"bundles?username=eq.{username}&select=bundle")
        if not rows:
            return None
        return _from_json_safe(rows[0]["bundle"])

    def deliver(self, raw):
        data = json.loads(raw)
        recipient = data.get("to") or data.get("recipient")
        if not recipient:
            raise ValueError("WireMessage без получателя")
        _req("POST", "messages", {
            "recipient": recipient, "payload": raw, "ts": int(time.time()),
        })

    def fetch(self, username):
        rows = _req("GET", f"messages?recipient=eq.{username}&order=id.asc&select=id,payload")
        if not rows:
            return []
        ids = ",".join(str(r["id"]) for r in rows)
        _req("DELETE", f"messages?id=in.({ids})")
        return [r["payload"] for r in rows]

    def heartbeat(self, username):
        _req("POST", "heartbeats?on_conflict=username", {
            "username": username, "ts": int(time.time()),
        })

    def is_online(self, username):
        rows = _req("GET", f"heartbeats?username=eq.{username}&select=ts")
        return bool(rows and time.time() - rows[0]["ts"] < 30)

    def stats(self):
        now = int(time.time())
        bundles = _req("GET", "bundles?select=username")
        hb = _req("GET", f"heartbeats?ts=gt.{now-30}&select=username")
        return {"total": len(bundles or []), "online": len(hb or [])}

    def clear_db(self):
        _req("DELETE", "bundles?username=neq.__none__")
        _req("DELETE", "messages?id=gt.0")
        _req("DELETE", "heartbeats?username=neq.__none__")
