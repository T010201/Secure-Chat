"""app.py — E2EE-мессенджер с паролями и авторизацией."""
import json, os, time, re, hashlib, secrets
import streamlit as st
from streamlit_autorefresh import st_autorefresh
import bcrypt
from collections import defaultdict
from streamlit_cookies_controller import CookieController

from client.messenger import Messenger, SecurityError, WireMessage
from server.relay import RelayServer

# 👇👇👇 ВАШЕ ИМЯ ДЛЯ ПРАВ АДМИНА 👇👇👇
ADMIN_USERNAME = "admin"
# 👆👆👆 -------------------------- 👆👆👆

# ---------- persisted client state ----------
STATE_DIR = os.path.join(os.path.dirname(__file__), "client_state")
os.makedirs(STATE_DIR, exist_ok=True)
AUTH_FILE = os.path.join(STATE_DIR, "users_auth.json")  # Файл с паролями
server = RelayServer()
cookies = CookieController()

def _path(uid): return os.path.join(STATE_DIR, f"{uid}.json")

# --- Функции для работы с паролями ---
def load_auth():
    if not os.path.exists(AUTH_FILE): return {}
    try:
        with open(AUTH_FILE) as f: return json.load(f)
    except: return {}

def save_auth(db):
    with open(AUTH_FILE, "w") as f: json.dump(db, f)

def hash_pwd(pwd: str) -> str:
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()

def verify_pwd(pwd: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pwd.encode(), hashed.encode())
    except Exception:
        return False

def check_and_upgrade(login_name, pwd, auth_db):
    """Проверяет пароль; старые sha256-хэши апгрейдит до bcrypt."""
    stored = auth_db.get(login_name)
    if not stored:
        return False
    # старый формат sha256 = 64 hex-символа
    if len(stored) == 64 and all(c in "0123456789abcdef" for c in stored):
        if hashlib.sha256(pwd.encode()).hexdigest() == stored:
            auth_db[login_name] = hash_pwd(pwd)
            save_auth(auth_db)
            return True
        return False
    return verify_pwd(pwd, stored)

# --- Rate limit на вход ---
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

# --- Работа с историей сообщений ---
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

# ---------- UI Настройки ----------
st.set_page_config(page_title="SecureChat E2EE", page_icon="🔒", layout="wide")
st.markdown("""
<style>
.stChatMessage { border-radius: 12px !important; padding: 8px 12px !important; margin-bottom: 8px !important; }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) { background: #2b5278; color: white; }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) { background: #1f2226; color: white; }
div.stButton > button { text-align: left; justify-content: flex-start; }
</style>
""", unsafe_allow_html=True)

# ---------- ЭКРАН АВТОРИЗАЦИИ ----------
if "authenticated_user" not in st.session_state:
    # пробуем восстановить сессию из cookie
    tok = cookies.get("sid")
    if tok and tok in st.session_state.get("_sessions", {}):
        st.session_state["authenticated_user"] = st.session_state["_sessions"][tok]

if "authenticated_user" not in st.session_state:
    st.title("🔒 Вход в SecureChat")

    auth_db = load_auth()
    tab_login, tab_reg = st.tabs(["🔑 Вход", "🆕 Регистрация"])

    # ВХОД
    with tab_login:
        login_name = st.text_input("Имя пользователя:", key="log_name")
        login_pwd = st.text_input("Пароль:", type="password", key="log_pwd")

        if st.button("Войти", type="primary", use_container_width=True):
            login_name = login_name.strip()
            if _too_many_attempts(login_name):
                st.error("Слишком много попыток. Подождите 5 минут.")
            elif check_and_upgrade(login_name, login_pwd, auth_db):
                token = secrets.token_urlsafe(32)
                st.session_state.setdefault("_sessions", {})[token] = login_name
                cookies.set("sid", token, max_age=30 * 24 * 3600)
                st.session_state["authenticated_user"] = login_name
                # Если в URL была ссылка-приглашение, сохраняем её
                if "peer" in st.query_params:
                    st.session_state["pending_peer"] = st.query_params["peer"]
                st.rerun()
            else:
                _register_fail(login_name)
                st.error("❌ Неверное имя или пароль.")

    # РЕГИСТРАЦИЯ
    with tab_reg:
        reg_name = st.text_input("Придумайте имя:", key="reg_name", placeholder="латиница, 3-20 символов")
        reg_pwd = st.text_input("Придумайте пароль:", type="password", key="reg_pwd")
        reg_pwd2 = st.text_input("Повторите пароль:", type="password", key="reg_pwd2")

        if st.button("Зарегистрироваться", type="primary", use_container_width=True):
            reg_name = reg_name.strip()
            if not _valid_username(reg_name):
                st.error("Имя должно быть от 3 до 20 символов (только английские буквы, цифры и _).")
            elif len(reg_pwd) < 4:
                st.error("Пароль должен быть не менее 4 символов.")
            elif reg_pwd != reg_pwd2:
                st.error("Пароли не совпадают.")
            elif reg_name in auth_db or os.path.exists(_path(reg_name)) or (server.fetch_bundle(reg_name) is not None):
                st.error(f"❌ Имя **'{reg_name}'** уже занято!")
            else:
                auth_db[reg_name] = hash_pwd(reg_pwd)
                save_auth(auth_db)
                token = secrets.token_urlsafe(32)
                st.session_state.setdefault("_sessions", {})[token] = reg_name
                cookies.set("sid", token, max_age=30 * 24 * 3600)
                st.session_state["authenticated_user"] = reg_name
                if "peer" in st.query_params:
                    st.session_state["pending_peer"] = st.query_params["peer"]
                st.success("Аккаунт создан! Входим...")
                st.rerun()

    # Если пользователь не авторизован, дальше код не выполняется
    st.stop()

# ---------- ОСНОВНОЙ КОД (ПОЛЬЗОВАТЕЛЬ АВТОРИЗОВАН) ----------
uid = st.session_state["authenticated_user"]
is_admin = (uid == ADMIN_USERNAME)

# Обработка входящего приглашения
def process_invite(raw_input, uid, messenger, peers, history, server):
    if not raw_input: return
    if "peer=" in raw_input:
        target_id = raw_input.split("peer=")[-1].split("&")[0].strip()
    else:
        target_id = raw_input.strip()

    if target_id == uid:
        st.warning("Это ваша собственная ссылка!")
        return

    bundle = server.fetch_bundle(target_id)
    if not bundle:
        st.error(f"Пользователь с именем '{target_id}' не найден (возможно, сервер перезагрузился).")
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

# Загрузка состояния мессенджера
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

# Автоматический переход по ссылке, если человек перешел по ней ДО входа
if "pending_peer" in st.session_state:
    invited_id = st.session_state.pop("pending_peer")
    process_invite(invited_id, uid, messenger, peers, history, server)

# ---------- Получение сообщений ----------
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

# ---------- БОКОВАЯ ПАНЕЛЬ ----------
with st.sidebar:
    st.title("🔒 SecureChat")

    if is_admin:
        try:
            stats = server.stats()
            col1, col2 = st.columns(2)
            col1.metric("Всего", stats.get("total", 0))
            col2.metric("Онлайн", stats.get("online", 0))
        except: pass

        with st.expander("🖥️ Сервер (Сброс) - Админ"):
            if st.button("🗑️ Очистить базу данных", type="primary", use_container_width=True):
                try:
                    server.clear_db()
                    for f in os.listdir(STATE_DIR):
                        os.remove(os.path.join(STATE_DIR, f))
                    st.session_state.clear()
                    st.rerun()
                except Exception as e:
                    st.error(f"Не удалось очистить: {e}")

    with st.expander(f"🪪 Профиль: {uid}", expanded=True):
        if is_admin:
            st.success(f"✅ **Ваша ссылка для друга:**\n`https://[ваш-сайт].streamlit.app/?peer={uid}`")
            st.text_input("Параметр для ссылки:", value=f"?peer={uid}", disabled=True)
        else:
            st.info("Вы можете отправлять сообщения. Чтобы пригласить кого-то, попросите у него ссылку вида `?peer=...`")

        if st.button("🚪 Выйти из аккаунта"):
            tok = cookies.get("sid")
            if tok:
                st.session_state.get("_sessions", {}).pop(tok, None)
                cookies.remove("sid")
            st.session_state.clear()
            st.rerun()

    # ---------- ПОИСК ПОЛЬЗОВАТЕЛЯ ----------
    st.subheader("🔍 Найти пользователя")
    search_nick = st.text_input("Ник", placeholder="alex", key="search_nick", label_visibility="collapsed")
    if st.button("Найти и открыть чат", use_container_width=True, key="btn_find"):
        search_nick = search_nick.strip()
        if not _valid_username(search_nick):
            st.error("Ник: 3–20 символов, латиница/цифры/_")
        elif search_nick == uid:
            st.warning("Это вы 🙂")
        elif search_nick in peers:
            st.session_state.active_peer = search_nick
            st.rerun()
        else:
            bundle = server.fetch_bundle(search_nick)
            if not bundle:
                st.error(f"@{search_nick} не в сети или не существует.\nПопросите его зайти и повторите.")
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

    # ---------- СПИСОК ЧАТОВ ----------
    st.subheader("💬 Ваши чаты")

    if "active_peer" not in st.session_state:
        st.session_state.active_peer = peers[0] if peers else None

    if not peers:
        st.info("Нет чатов.")
    else:
        for p in peers:
            last = history.get(p, [])
            preview, when = "", ""
            if last:
                direction, text, ts = last[-1]
                mark = "Вы: " if direction == "out" else ""
                short = text[:30] + ("…" if len(text) > 30 else "")
                preview = f"{mark}{short}"
                when = time.strftime("%H:%M", time.localtime(ts))
            label = f"**{p}**"
            if when:
                label += f"  ·  {when}"
            if preview:
                label += f"\n{preview}"
            btn_type = "primary" if st.session_state.get("active_peer") == p else "secondary"
            if st.button(label, key=f"btn_{p}", use_container_width=True, type=btn_type):
                st.session_state.active_peer = p
                st.rerun()

# ---------- ГЛАВНЫЙ ЭКРАН ----------
active = st.session_state.get("active_peer")

if not active and peers:
    st.session_state.active_peer = peers[0]
    active = peers[0]

if not active:
    st.title("👋 Добро пожаловать в SecureChat")
    st.markdown("Этот мессенджер использует **сквозное шифрование**.")
    st.divider()

    if not is_admin:
        st.subheader("Подключиться к другу")
        new_link = st.text_input(
            "Введите ник или вставьте ссылку",
            placeholder="alex   или   https://...?peer=alex"
        )
        if st.button("Подключиться", use_container_width=True, type="primary"):
            process_invite(new_link, uid, messenger, peers, history, server)
    else:
        st.subheader("Пригласить друга (Вы Админ)")
        with st.expander("Инструкция", expanded=True):
            st.markdown(f"""
            1. Скопируйте эту ссылку: `https://[ваш-сайт].streamlit.app/?peer={uid}`
            2. Отправьте её другу.
            3. Когда друг перейдет по ней, у вас здесь появится чат.
            """)
        st.write("---")
        st.subheader("Или подключиться к другому")
        col1, col2 = st.columns([3, 1])
        with col1:
            new_link = st.text_input("Вставьте имя друга", placeholder="alex", label_visibility="collapsed")
        with col2:
            if st.button("Войти в чат", use_container_width=True):
                process_invite(new_link, uid, messenger, peers, history, server)

else:
    st.title(f"💬 {active}")
    st.caption("Сквозное шифрование включено · Сервер ключей не имеет")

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

    if prompt := st.chat_input(f"Написать {active}..."):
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
