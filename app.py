"""app.py — SecureChat: зимняя тема, интерфейс как в WhatsApp/Telegram."""
import json, os, time, re, hashlib, secrets
import streamlit as st
from streamlit_autorefresh import st_autorefresh
import bcrypt
from collections import defaultdict
from streamlit_cookies_controller import CookieController

from client.messenger import Messenger, SecurityError, WireMessage
from server.relay import RelayServer

# ============================================================
#  НАСТРОЙКИ
# ============================================================
ADMIN_USERNAME = "DarKing"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "mlt281218")
ADMIN_DISPLAY_NAME = "Администратор"

BASE_URL = os.environ.get(
    "BASE_URL", "https://secure-chat-keczmicahwbzwxor46tlle.streamlit.app"
)
# ============================================================

STATE_DIR = os.path.join(os.path.dirname(__file__), "client_state")
os.makedirs(STATE_DIR, exist_ok=True)
AUTH_FILE = os.path.join(STATE_DIR, "users_auth.json")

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
    rec = auth_db.get(login_name)
    if rec is None:
        return False
    stored = rec.get("pwd_hash") if isinstance(rec, dict) else rec
    if not stored:
        return False
    if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored):
        if hashlib.sha256(pwd.encode()).hexdigest() == stored:
            if isinstance(rec, dict):
                rec["pwd_hash"] = hash_pwd(pwd)
            else:
                auth_db[login_name] = {
                    "pwd_hash": hash_pwd(pwd), "display_name": login_name,
                    "created_at": time.time(), "is_admin": False,
                }
            save_auth(auth_db)
            return True
        return False
    return verify_pwd(pwd, stored)

def ensure_admin(auth_db: dict):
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
    except Exception as e:
        st.warning(f"Не удалось сохранить состояние: {e}")

# ============================================================
#  ЗИМНЯЯ ТЕМА + СТИЛИ
# ============================================================
st.set_page_config(page_title="SecureChat ❄️", page_icon="❄️", layout="wide",
                   initial_sidebar_state="collapsed")

st.markdown("""
<style>
:root {
  --bg-deep:#0a1220;
  --bg-panel:#101a2e;
  --bg-card:#16233d;
  --border:#22314f;
  --accent:#5aa9ff;
  --accent2:#8fd3ff;
  --muted:#8fa3c7;
  --text:#eaf2ff;
  --bubble-in:#1e2d4a;
  --bubble-out:#2f6fd0;
}

html, body, [class*="css"] {
  font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
  color: var(--text);
}

/* Фон с зимним градиентом и «снегом» */
.stApp {
  background:
    radial-gradient(1200px 600px at 10% -10%, rgba(143,211,255,0.15), transparent 60%),
    radial-gradient(900px 500px at 110% 10%, rgba(90,169,255,0.12), transparent 55%),
    linear-gradient(180deg, #0a1220 0%, #0d1729 40%, #0a1220 100%);
  background-attachment: fixed;
}

/* Снежинки на фоне */
.stApp::before {
  content: "❄  ❅   ❄    ❅  ❄   ❅    ❄  ❅   ❄";
  position: fixed;
  top: -10px; left: 0; right: 0;
  text-align: center;
  font-size: 26px;
  letter-spacing: 40px;
  color: rgba(200,230,255,0.18);
  pointer-events: none;
  z-index: 0;
  animation: snow 18s linear infinite;
}
@keyframes snow {
  0%   { transform: translateY(-20px); }
  100% { transform: translateY(110vh); }
}

/* Карточки */
.card {
  background: linear-gradient(180deg, rgba(22,35,61,0.95), rgba(16,26,46,0.95));
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 14px 16px;
  margin-bottom: 10px;
  box-shadow: 0 8px 24px rgba(0,0,0,0.35);
}

/* Пузыри сообщений */
[data-testid="stChatMessage"] {
  border-radius: 16px !important;
  padding: 10px 14px !important;
  margin-bottom: 8px !important;
  border: 1px solid var(--border);
  max-width: 78%;
}
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) {
  background: var(--bubble-out) !important;
  margin-left: auto !important;
  border-bottom-right-radius: 4px !important;
}
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) {
  background: var(--bubble-in) !important;
  margin-right: auto !important;
  border-bottom-left-radius: 4px !important;
}

/* Кнопки */
div.stButton > button {
  text-align: left;
  justify-content: flex-start;
  width: 100%;
  border-radius: 12px;
  padding: 10px 12px;
  background: rgba(22,35,61,0.8);
  border: 1px solid var(--border);
  color: var(--text);
  transition: all .15s ease;
}
div.stButton > button:hover {
  border-color: var(--accent);
  background: rgba(90,169,255,0.12);
}
div.stButton > button[kind="primary"] {
  background: linear-gradient(180deg, #3d7fe0, #2f6fd0);
  border-color: #2f6fd0;
  color: #fff;
}

/* Поля ввода */
input, textarea {
  background: rgba(10,18,32,0.8) !important;
  border: 1px solid var(--border) !important;
  border-radius: 10px !important;
  color: var(--text) !important;
}

/* Вход по центру */
.auth-wrap { max-width: 420px; margin: 40px auto 0 auto; }
.auth-title { text-align: center; font-size: 30px; font-weight: 800;
              letter-spacing: 1px; margin-bottom: 6px;
              background: linear-gradient(90deg,#8fd3ff,#5aa9ff,#c9e8ff);
              -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
.auth-sub   { text-align: center; color: var(--muted); margin-bottom: 22px; }

/* Аватар */
.avatar {
  display:inline-flex; align-items:center; justify-content:center;
  width:40px; height:40px; border-radius:50%;
  background: linear-gradient(135deg,#5aa9ff,#8fd3ff);
  color:#fff; font-weight:800; margin-right:10px; flex-shrink:0;
  box-shadow: 0 0 0 2px rgba(143,211,255,0.35);
}

/* Список чатов */
.chat-item { display:flex; align-items:center; padding:10px 12px;
             border-radius:12px; border:1px solid var(--border);
             background: rgba(22,35,61,0.6); margin-bottom:8px; }
.chat-preview { color: var(--muted); font-size: 12px; white-space: nowrap;
                overflow: hidden; text-overflow: ellipsis; max-width: 220px; }

.online-dot { width:10px; height:10px; border-radius:50%;
              background:#39d98a; display:inline-block; margin-right:6px;
              box-shadow:0 0 8px #39d98a; }
.offline-dot { width:10px; height:10px; border-radius:50%;
               background:#55627a; display:inline-block; margin-right:6px; }

/* Скрыть лишний сайдбар-хедер */
section[data-testid="stSidebar"] { background: rgba(10,18,32,0.9) !important;
                                    border-right: 1px solid var(--border); }
</style>
""", unsafe_allow_html=True)

# ============================================================
#  АВТОРИЗАЦИЯ
# ============================================================
def _init_sessions():
    st.session_state.setdefault("_sessions", {})

def _login_ok(uid: str):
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

if "authenticated_user" not in st.session_state:
    tok = None
    try: tok = cookies.get("sid")
    except Exception: pass
    if tok and tok in st.session_state.get("_sessions", {}):
        st.session_state["authenticated_user"] = st.session_state["_sessions"][tok]

if "authenticated_user" not in st.session_state:
    auth_db = load_auth()
    st.markdown('<div class="auth-wrap">', unsafe_allow_html=True)
    st.markdown('<div class="auth-title">❄️ SecureChat</div>', unsafe_allow_html=True)
    st.markdown('<div class="auth-sub">Сквозное шифрование · аккаунты как в Instagram</div>',
                unsafe_allow_html=True)

    tab_login, tab_reg = st.tabs(["🔑 Вход", "🆕 Регистрация"])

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

    with tab_reg:
        reg_name = st.text_input("Username", key="reg_name", placeholder="латиница, 3–20 символов")
        reg_disp = st.text_input("Отображаемое имя (может повторяться)", key="reg_disp", placeholder="Алекс")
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
#  ОСНОВНОЙ КОД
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
        st.error(f"Ошибка безопасности: {e}")
    except Exception as e:
        st.error(f"Ошибка при подключении: {type(e).__name__}: {e}")

# загрузка мессенджера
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
    server.publish_bundle(uid, messenger.publish_bundle())
except Exception as e:
    st.warning(f"Не удалось опубликовать bundle: {type(e).__name__}: {e}")

if "pending_peer" in st.session_state:
    invited_id = st.session_state.pop("pending_peer")
    process_invite(invited_id, uid, messenger, peers, history, server)

# ---------- Приём сообщений ----------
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
            except Exception as e:
                st.warning(f"Не удалось разобрать входящее: {e}")
        save_client_state(uid, messenger, history, peers)
        st.rerun()
except Exception as e:
    st.warning(f"Ошибка получения сообщений: {type(e).__name__}: {e}")

# ============================================================
#  САЙДБАР (профиль, поиск, чаты)
# ============================================================
with st.sidebar:
    st.markdown("### ❄️ SecureChat")
    st.markdown(
        f'<div class="card" style="display:flex;align-items:center;">'
        f'<span class="avatar">{initials(display_of(uid))}</span>'
        f'<div><b>{display_of(uid)}</b><br>'
        f'<span style="color:#8fa3c7;font-size:12px;">@{uid}'
        f'{" · админ" if is_admin else ""}</span></div></div>',
        unsafe_allow_html=True,
    )

    if is_admin:
        with st.expander("🛠️ Админ-панель", expanded=False):
            try:
                stats = server.stats()
                c1, c2 = st.columns(2)
                c1.metric("Всего", stats.get("total", 0))
                c2.metric("Онлайн", stats.get("online", 0))
            except Exception as e:
                st.warning(f"stats: {e}")
            if st.button("🗑️ Очистить базу данных", type="primary", use_container_width=True):
                try:
                    server.clear_db()
                    for f in os.listdir(STATE_DIR):
                        os.remove(os.path.join(STATE_DIR, f))
                    st.session_state.clear()
                    st.rerun()
                except Exception as e:
                    st.error(f"Не удалось очистить: {e}")

    with st.expander("🔗 Моя ссылка-приглашение", expanded=False):
        st.code(f"{BASE_URL}/?peer={uid}", language=None)
        st.caption("Отправьте другу. Пока вы онлайн — он сразу попадёт в чат.")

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
                except Exception as e:
                    st.error(f"{type(e).__name__}: {e}")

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
                short = text[:26] + ("…" if len(text) > 26 else "")
                preview = f"{mark}{short}"
                when = time.strftime("%H:%M", time.localtime(ts))
            online = server.is_online(p)
            dot = '<span class="online-dot"></span>' if online else '<span class="offline-dot"></span>'
            label = f"{display_of(p)}  ·  @{p}"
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
    st.markdown(f"## ❄️ Привет, {display_of(uid)}!")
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
    online = server.is_online(active)
    status = "в сети" if online else "не в сети"
    dot = '<span class="online-dot"></span>' if online else '<span class="offline-dot"></span>'
    st.markdown(
        f'<div class="card" style="display:flex;align-items:center;">'
        f'<span class="avatar">{initials(display_of(active))}</span>'
        f'<div><b style="font-size:18px;">{display_of(active)}</b> '
        f'<span style="color:#8fa3c7;">@{active}</span><br>'
        f'{dot}<span style="color:#8fa3c7;font-size:12px;">{status} · 🔒 сквозное шифрование</span>'
        f'</div></div>',
        unsafe_allow_html=True,
    )

    if active in messenger.trusted:
        with st.expander("🔐 Safety Number (сверьте с собеседником)"):
            st.code(messenger.trusted[active]["fingerprint"], language="text")
            st.caption("Если отпечатки совпадают — MITM исключён.")

    with st.container(height=520):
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
            st.error(f"Ошибка сервера: {type(e).__name__}: {e}")

st_autorefresh(interval=2000, key="poll")
