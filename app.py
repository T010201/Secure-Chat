"""app.py — E2EE-мессенджер: аккаунты как в Инсте, админ без регистрации."""
import json, os, time, re, hashlib, secrets
import streamlit as st
from streamlit_autorefresh import st_autorefresh
import bcrypt
from collections import defaultdict
from streamlit_cookies_controller import CookieController

from client.messenger import Messenger, SecurityError, WireMessage
from server.relay import RelayServer

# ============================================================
#  НАСТРОЙКИ АДМИНА  (поменяй под себя)
# ============================================================
ADMIN_USERNAME = "DarKing"
ADMIN_PASSWORD = "mlt281218"          # ← смени! лучше через .env
ADMIN_DISPLAY_NAME = "Администратор"

# Базовый URL приложения (Streamlit Cloud). Нужен для ссылок-приглашений.
BASE_URL = os.environ.get("BASE_URL", "https://secure-chat-keczmicahwbzwxor46tlle.streamlit.app")
# ============================================================

STATE_DIR = os.path.join(os.path.dirname(__file__), "client_state")
os.makedirs(STATE_DIR, exist_ok=True)
AUTH_FILE = os.path.join(STATE_DIR, "users_auth.json")   # {username: {pwd_hash, display_name, created_at, is_admin}}
server = RelayServer()
cookies = CookieController()

def _path(uid): return os.path.join(STATE_DIR, f"{uid}.json")

# ---------- Пароли / аккаунты ----------
def load_auth() -> dict:
    if not os.path.exists(AUTH_FILE): return {}
    try:
        with open(AUTH_FILE) as f: return json.load(f)
    except Exception: return {}

def save_auth(db: dict):
    with open(AUTH_FILE, "w") as f: json.dump(db, f, ensure_ascii=False, indent=2)

def hash_pwd(pwd: str) -> str:
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()

def verify_pwd(pwd: str, hashed: str) -> bool:
    try: return bcrypt.checkpw(pwd.encode(), hashed.encode())
    except Exception: return False

def check_and_upgrade(login_name, pwd, auth_db):
    """Проверяет пароль; поддерживает старый формат sha256 → bcrypt."""
    rec = auth_db.get(login_name)
    if rec is None:
        return False
    stored = rec.get("pwd_hash") if isinstance(rec, dict) else rec
    if not stored:
        return False
    # старый sha256
    if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored):
        if hashlib.sha256(pwd.encode()).hexdigest() == stored:
            if isinstance(rec, dict):
                rec["pwd_hash"] = hash_pwd(pwd)
            else:
                auth_db[login_name] = {"pwd_hash": hash_pwd(pwd), "display_name": login_name,
                                       "created_at": time.time(), "is_admin": False}
            save_auth(auth_db)
            return True
        return False
    return verify_pwd(pwd, stored)

def ensure_admin(auth_db: dict):
    """Создаёт/обновляет запись админа — чтобы не регистрировался вручную."""
    rec = auth_db.get(ADMIN_USERNAME)
    if not rec or not isinstance(rec, dict):
        auth_db[ADMIN_USERNAME] = {
            "pwd_hash": hash_pwd(ADMIN_PASSWORD),
            "display_name": ADMIN_DISPLAY_NAME,
            "created_at": time.time(),
            "is_admin": True,
        }
        save_auth(auth_db)
    else:
        # синхронизируем пароль/имя с константами
        if not verify_pwd(ADMIN_PASSWORD, rec.get("pwd_hash", "")):
            rec["pwd_hash"] = hash_pwd(ADMIN_PASSWORD)
        rec["display_name"] = ADMIN_DISPLAY_NAME
        rec["is_admin"] = True
        save_auth(auth_db)

# ---------- Rate limit ----------
_attempts = defaultdict(list)
def _too_many_attempts(name: str) -> bool:
    now = time.time()
    _attempts[name] = [t for t in _attempts[name] if now - t < 300]
    return len(_attempts[name]) >= 5
def _register_fail(name: str):
    _attempts[name].append(time.time())

# ---------- Валидация ----------
def _valid_username(value) -> bool:
    if not value or not isinstance(value, str): return False
    return bool(re.match(r"^[a-zA-Z0-9_]{3,20}$", value))

# ---------- Состояние клиента ----------
def load_client_state(uid):
    p = _path(uid)
    if not os.path.exists(p): return None
    try:
        with open(p) as f: return json.load(f)
    except Exception: return None

def save_client_state(uid, messenger, history, peers):
    try:
        with open(_path(uid), "w") as f:
            json.dump({
                "messenger": messenger.to_dict(),
                "history": {p: [list(x) for x in h] for p, h in history.items()},
                "peers": peers,
            }, f)
    except Exception: pass

# ============================================================
#  UI: тема и стили
# ============================================================
st.set_page_config(page_title="SecureChat", page_icon="🔒", layout="wide",
                   initial_sidebar_state="expanded")

st.markdown("""
<style>
:root { --bg:#0e1116; --panel:#161b22; --border:#2a313c; --accent:#4f8cff; --muted:#8b949e; }
html, body, [class*="css"] { font-family: -apple-system, "Segoe UI", Roboto, sans-serif; }
.stApp { background: var(--bg); }

/* --- карточки --- */
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
        padding: 16px 18px; margin-bottom: 12px; }

/* --- чат-пузыри --- */
[data-testid="stChatMessage"] { border-radius: 14px !important; padding: 10px 14px !important;
                                margin-bottom: 8px !important; border: 1px solid var(--border); }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {
    background: #1f3a5f !important; }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {
    background: #1b1f27 !important; }

/* --- кнопки чатов --- */
div.stButton > button { text-align: left; justify-content: flex-start; width: 100%;
                        border-radius: 10px; padding: 10px 12px; }
div.stButton > button[kind="primary"] { background: var(--accent); border-color: var(--accent); }

/* --- форма входа по центру --- */
.auth-wrap { max-width: 420px; margin: 40px auto 0 auto; }
.auth-title { text-align: center; font-size: 28px; font-weight: 700; margin-bottom: 6px; }
.auth-sub   { text-align: center; color: var(--muted); margin-bottom: 22px; }
.avatar { display:inline-flex; align-items:center; justify-content:center;
          width:38px; height:38px; border-radius:50%; background:var(--accent);
          color:#fff; font-weight:700; margin-right:10px; }
</style>
""", unsafe_allow_html=True)

# ============================================================
#  АВТОРИЗАЦИЯ
# ============================================================
def _init_sessions():
    st.session_state.setdefault("_sessions", {})

def _login_ok(uid: str):
    """Создаёт cookie-сессию и ставит authenticated_user."""
    _init_sessions()
    token = secrets.token_urlsafe(32)
    st.session_state["_sessions"][token] = uid
    try: cookies.set("sid", token, max_age=30 * 24 * 3600)
    except Exception: pass
    st.session_state["authenticated_user"] = uid
    if "peer" in st.query_params:
        st.session_state["pending_peer"] = st.query_params["peer"]

_init_sessions()
ensure_admin(load_auth())

# восстановление из cookie
if "authenticated_user" not in st.session_state:
    tok = None
    try: tok = cookies.get("sid")
    except Exception: pass
    if tok and tok in st.session_state.get("_sessions", {}):
        st.session_state["authenticated_user"] = st.session_state["_sessions"][tok]

# ---------- Экран входа ----------
if "authenticated_user" not in st.session_state:
    auth_db = load_auth()

    st.markdown('<div class="auth-wrap">', unsafe_allow_html=True)
    st.markdown('<div class="auth-title">🔒 SecureChat</div>', unsafe_allow_html=True)
    st.markdown('<div class="auth-sub">Сквозное шифрование · аккаунты как в Instagram</div>',
                unsafe_allow_html=True)

    tab_login, tab_reg = st.tabs(["🔑 Вход", "🆕 Регистрация"])

    # --- ВХОД ---
    with tab_login:
        login_name = st.text_input("Имя пользователя", key="log_name", placeholder="username")
        login_pwd  = st.text_input("Пароль", type="password", key="log_pwd")
        if st.button("Войти", type="primary", use_container_width=True):
            login_name = login_name.strip()
            if _too_many_attempts(login_name):
                st.error("Слишком много попыток. Подождите 5 минут.")
            elif check_and_upgrade(login_name, login_pwd, auth_db):
                _login_ok(login_name)
                st.rerun()
            else:
                _register_fail(login_name)
                st.error("❌ Неверное имя или пароль.")

        st.caption("Админ входит под своим логином — регистрация не нужна.")

    # --- РЕГИСТРАЦИЯ ---
    with tab_reg:
        reg_name = st.text_input("Username", key="reg_name",
                                 placeholder="латиница, 3–20 символов")
        reg_disp = st.text_input("Отображаемое имя (может повторяться)",
                                 key="reg_disp", placeholder="Алекс")
        reg_pwd  = st.text_input("Пароль", type="password", key="reg_pwd")
        reg_pwd2 = st.text_input("Повторите пароль", type="password", key="reg_pwd2")

        if st.button("Создать аккаунт", type="primary", use_container_width=True):
            reg_name = reg_name.strip()
            reg_disp = (reg_disp or reg_name).strip()[:40]
            if not _valid_username(reg_name):
                st.error("Username: 3–20 символов, только латиница, цифры и _.")
            elif reg_name == ADMIN_USERNAME:
                st.error("Это имя занято администратором.")
            elif len(reg_pwd) < 6:
                st.error("Пароль минимум 6 символов.")
            elif reg_pwd != reg_pwd2:
                st.error("Пароли не совпадают.")
            elif reg_name in auth_db or os.path.exists(_path(reg_name)) or \
                 (server.fetch_bundle(reg_name) is not None):
                st.error(f"❌ Username **@{reg_name}** уже занят.")
            else:
                auth_db[reg_name] = {
                    "pwd_hash": hash_pwd(reg_pwd),
                    "display_name": reg_disp,
                    "created_at": time.time(),
                    "is_admin": False,
                }
                save_auth(auth_db)
                _login_ok(reg_name)
                st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)
    st.stop()

# ============================================================
#  ОСНОВНОЙ КОД (авторизован)
# ============================================================
uid = st.session_state["authenticated_user"]
auth_db = load_auth()
is_admin = (uid == ADMIN_USERNAME)

def display_of(username: str) -> str:
    rec = auth_db.get(username)
    if isinstance(rec, dict) and rec.get("display_name"):
        return rec["display_name"]
    return username

def initials(name: str) -> str:
    return (name[:2] or "?").upper()

# --- Приглашения ---
def process_invite(raw_input, uid, messenger, peers, history, server):
    if not raw_input: return
    if "peer=" in raw_input:
        target_id = raw_input.split("peer=")[-1].split("&")[0].strip()
    else:
        target_id = raw_input.strip()

    if target_id == uid:
        st.warning("Это ваша собственная ссылка 🙂"); return

    bundle = server.fetch_bundle(target_id)
    if not bundle:
        st.error(f"⚠️ **@{target_id}** сейчас не в сети. Попросите его открыть приложение и нажать «Войти».")
        if st.button("🔄 Попробовать снова", key=f"retry_{target_id}"):
            st.rerun()
        return

    try:
        messenger.start_session(target_id, bundle)
        if target_id not in peers:
            peers.append(target_id)
            history.setdefault(target_id, [])
            save_client_state(uid, messenger, history, peers)
        st.session_state.active_peer = target_id
        st.rerun()
    except SecurityError as e:
        st.error(str(e))

# --- Загрузка мессенджера ---
if "messenger" not in st.session_state or st.session_state.messenger.user_id != uid:
    saved = load_client_state(uid)
    if saved:
        m = Messenger.from_dict(saved["messenger"])
        st.session_state.history = {p: [tuple(x) for x in h] for p, h in saved["history"].items()}
        st.session_state.peers = list(saved["peers"])
    else:
        m = Messenger(uid)
        st.session_state.history = {}
        st.session_state.peers = []
    st.session_state.messenger = m

messenger: Messenger = st.session_state.messenger
history: dict = st.session_state.history
peers: list = st.session_state.peers

try:
    server.heartbeat(uid)
    if "bundle_published" not in st.session_state:
        server.publish_bundle(uid, messenger.publish_bundle())
        st.session_state.bundle_published = True
except Exception:
    pass

if "pending_peer" in st.session_state:
    invited_id = st.session_state.pop("pending_peer")
    process_invite(invited_id, uid, messenger, peers, history, server)

# --- Приём сообщений ---
try:
    incoming = server.fetch(uid)
    if incoming:
        for raw in incoming:
            try:
                msg = WireMessage.deserialize(raw)
                if msg.sender not in peers:
                    peers.append(msg.sender)
                    history.setdefault(msg.sender, [])
                try:
                    text = messenger.receive(msg)
                    history[msg.sender].append(("in", text, time.time()))
                except SecurityError as e:
                    history[msg.sender].append(("err", str(e), time.time()))
            except Exception:
                pass
        save_client_state(uid, messenger, history, peers)
        st.rerun()
except Exception:
    pass

# ============================================================
#  САЙДБАР
# ============================================================
with st.sidebar:
    st.markdown(f"### 🔒 SecureChat")
    st.markdown(
        f'<div style="display:flex;align-items:center;margin-bottom:8px;">'
        f'<span class="avatar">{initials(display_of(uid))}</span>'
        f'<div><b>{display_of(uid)}</b><br>'
        f'<span style="color:#8b949e;font-size:12px;">@{uid}'
        f'{" · админ" if is_admin else ""}</span></div></div>',
        unsafe_allow_html=True,
    )

    # --- Админ-панель: только у админа ---
    if is_admin:
        with st.expander("🛠️ Админ-панель", expanded=False):
            try:
                stats = server.stats()
                c1, c2 = st.columns(2)
                c1.metric("Всего", stats.get("total", 0))
                c2.metric("Онлайн", stats.get("online", 0))
            except Exception:
                pass
            if st.button("🗑️ Очистить базу данных", type="primary", use_container_width=True):
                try:
                    server.clear_db()
                    for f in os.listdir(STATE_DIR):
                        os.remove(os.path.join(STATE_DIR, f))
                    st.session_state.clear()
                    st.rerun()
                except Exception as e:
                    st.error(f"Не удалось очистить: {e}")

    # --- Ссылка-приглашение: у всех ---
    with st.expander("https://secure-chat-keczmicahwbzwxor46tlle.streamlit.app", expanded=False):
        st.code(f"{BASE_URL}/?peer={uid}", language=None)
        st.caption("Отправьте другу. Пока вы онлайн — он сразу попадёт в чат.")

    # --- Поиск пользователя ---
    st.markdown("#### 🔍 Найти пользователя")
    search_nick = st.text_input("Username", placeholder="alex",
                                key="search_nick", label_visibility="collapsed")
    if st.button("Найти и открыть чат", use_container_width=True, key="btn_find"):
        search_nick = search_nick.strip()
        if not _valid_username(search_nick):
            st.error("Username: 3–20 символов, латиница/цифры/_.")
        elif search_nick == uid:
            st.warning("Это вы 🙂")
        elif search_nick in peers:
            st.session_state.active_peer = search_nick
            st.rerun()
        else:
            bundle = server.fetch_bundle(search_nick)
            if not bundle:
                st.error(f"@{search_nick} не в сети или не существует.")
            else:
                try:
                    messenger.start_session(search_nick, bundle)
                    peers.append(search_nick)
                    history.setdefault(search_nick, [])
                    save_client_state(uid, messenger, history, peers)
                    st.session_state.active_peer = search_nick
                    st.rerun()
                except SecurityError as e:
                    st.error(f"⚠ {e}")

    # --- Список чатов ---
    st.markdown("#### 💬 Чаты")
    if "active_peer" not in st.session_state:
        st.session_state.active_peer = peers[0] if peers else None

    if not peers:
        st.info("Пока нет чатов.")
    else:
        for p in peers:
            last = history.get(p, [])
            preview, when = "", ""
            if last:
                direction, text, ts = last[-1]
                mark = "Вы: " if direction == "out" else ""
                short = text[:28] + ("…" if len(text) > 28 else "")
                preview = f"{mark}{short}"
                when = time.strftime("%H:%M", time.localtime(ts))
            label = f"**{display_of(p)}**  ·  @{p}"
            if when: label += f"\n{when}"
            if preview: label += f"  {preview}"
            btn_type = "primary" if st.session_state.get("active_peer") == p else "secondary"
            if st.button(label, key=f"btn_{p}", use_container_width=True, type=btn_type):
                st.session_state.active_peer = p
                st.rerun()

    st.markdown("---")
    if st.button("🚪 Выйти из аккаунта", use_container_width=True):
        try:
            tok = cookies.get("sid")
            if tok:
                st.session_state.get("_sessions", {}).pop(tok, None)
                cookies.remove("sid")
        except Exception:
            pass
        st.session_state.clear()
        st.rerun()

# ============================================================
#  ГЛАВНЫЙ ЭКРАН
# ============================================================
active = st.session_state.get("active_peer")
if not active and peers:
    st.session_state.active_peer = peers[0]
    active = peers[0]

if not active:
    st.markdown('<div class="auth-wrap">', unsafe_allow_html=True)
    st.markdown(f"## 👋 Привет, {display_of(uid)}!")
    st.caption("Этот мессенджер использует сквозное шифрование (X3DH + Double Ratchet).")

    st.markdown('<div class="card">', unsafe_allow_html=True)
    st.markdown("#### Добавить чат")
    new_contact = st.text_input(
        "Username друга или ссылка-приглашение",
        placeholder="alex   или   https://.../?peer=alex",
    )
    if st.button("Открыть чат", use_container_width=True, type="primary"):
        process_invite(new_contact, uid, messenger, peers, history, server)
    st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

else:
    # ---- шапка чата ----
    st.markdown(
        f'<div class="card" style="display:flex;align-items:center;">'
        f'<span class="avatar">{initials(display_of(active))}</span>'
        f'<div><b style="font-size:18px;">{display_of(active)}</b> '
        f'<span style="color:#8b949e;">@{active}</span><br>'
        f'<span style="color:#8b949e;font-size:12px;">🔒 сквозное шифрование</span></div></div>',
        unsafe_allow_html=True,
    )

    if active in messenger.trusted:
        with st.expander("🔐 Safety Number (сверьте с собеседником)"):
            st.code(messenger.trusted[active]["fingerprint"], language="text")
            st.caption("Если отпечатки совпадают — MITM исключён.")

    with st.container(height=500):
        for direction, text, ts in history.get(active, []):
            if direction == "in":
                with st.chat_message("assistant", avatar="👤"): st.write(text)
            elif direction == "out":
                with st.chat_message("user", avatar="👨"): st.write(text)
            else:
                st.error(f"⚠ {text}")

    if prompt := st.chat_input(f"Написать {display_of(active)}..."):
        try:
            wire = messenger.send(active, prompt)
            server.deliver(wire.serialize())
            history.setdefault(active, []).append(("out", prompt, time.time()))
            save_client_state(uid, messenger, history, peers)
            st.rerun()
        except SecurityError as e:
            st.error(f"Ошибка шифрования: {e}")
        except Exception as e:
            st.error(f"Ошибка сервера: {e}")

st_autorefresh(interval=2000, key="poll")
