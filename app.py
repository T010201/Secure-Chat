"""app.py — E2EE-мессенджер с регистрацией и проверкой имен."""
import json, os, time, re
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from client.messenger import Messenger, SecurityError, WireMessage
from server.relay import RelayServer

# 👇👇👇 ВАШЕ ИМЯ ДЛЯ ПРАВ АДМИНА 👇👇👇
# Обязательно поменяйте на ваше имя (например, "boss" или "admin_ivan")
ADMIN_USERNAME = "admin"
# 👆👆👆 -------------------------- 👆👆👆

# ---------- Настройка хранилища ----------
STATE_DIR = os.path.join(os.path.dirname(__file__), "client_state")
os.makedirs(STATE_DIR, exist_ok=True)
def _path(uid): return os.path.join(STATE_DIR, f"{uid}.json")

def load_client_state(uid):
    p = _path(uid)
    if not os.path.exists(p): return None
    try:
        with open(p) as f: return json.load(f)
    except Exception:
        return None

def save_client_state(uid, messenger, history, peers):
    try:
        with open(_path(uid), "w") as f:
            json.dump({
                "messenger": messenger.to_dict(),
                "history": {p: [list(x) for x in h] for p, h in history.items()},
                "peers": peers,
            }, f)
    except Exception:
        pass

def _valid_username(value) -> bool:
    if not value or not isinstance(value, str): return False
    return bool(re.match(r"^[a-zA-Z0-9_]{3,20}$", value))

# Инициализируем сервер ДО экрана входа, чтобы проверять имена
server = RelayServer()

# ---------- UI ----------
st.set_page_config(page_title="SecureChat E2EE", page_icon="🔒", layout="wide")
st.markdown("""
<style>
.stChatMessage { border-radius: 12px !important; padding: 8px 12px !important; margin-bottom: 8px !important; }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarUser"]) { background: #2b5278; color: white; }
[data-testid="stChatMessage"]:has([data-testid="stChatMessageAvatarAssistant"]) { background: #1f2226; color: white; }
div.stButton > button { text-align: left; justify-content: flex-start; }
</style>
""", unsafe_allow_html=True)

# ---------- ЭКРАН ВХОДА / РЕГИСТРАЦИИ ----------
uid = st.query_params.get("uid")

if not _valid_username(uid):
    st.title("🔒 Добро пожаловать в SecureChat")

    tab_reg, tab_login = st.tabs(["🆕 Регистрация", "🔑 Вход"])

    with tab_reg:
        st.markdown("Придумайте уникальное имя (латиница, цифры, от 3 до 20 символов).")
        new_name = st.text_input("Ваше новое имя:", placeholder="например, alex")

        if st.button("Зарегистрироваться", type="primary", use_container_width=True):
            new_name = new_name.strip()
            if not _valid_username(new_name):
                st.error("Имя должно быть от 3 до 20 символов (только английские буквы, цифры и _)")
            else:
                # ПРОВЕРКА: ЗАНЯТО ЛИ ИМЯ
                is_taken = os.path.exists(_path(new_name)) or (server.fetch_bundle(new_name) is not None)

                if is_taken:
                    st.error(f"❌ Имя **'{new_name}'** уже занято другим пользователем! Придумайте другое.")
                else:
                    st.query_params["uid"] = new_name
                    st.rerun()

    with tab_login:
        st.markdown("Введите имя, под которым вы уже регистрировались.")
        old_name = st.text_input("Ваше имя:", placeholder="например, alex")

        if st.button("Войти", type="primary", use_container_width=True):
            old_name = old_name.strip()
            if not _valid_username(old_name):
                st.error("Некорректное имя.")
            else:
                # ПРОВЕРКА: СУЩЕСТВУЕТ ЛИ ТАКОЕ ИМЯ
                is_registered = os.path.exists(_path(old_name)) or (server.fetch_bundle(old_name) is not None)

                if not is_registered:
                    st.error(f"❌ Имя **'{old_name}'** не найдено. Сначала зарегистрируйтесь.")
                else:
                    st.query_params["uid"] = old_name
                    st.rerun()

    # Если пользователь не вошел, останавливаем выполнение
    st.stop()

# ---------- ОСНОВНОЙ КОД (ПОСЛЕ ВХОДА) ----------
is_admin = (uid == ADMIN_USERNAME)

def process_invite(raw_input, uid, messenger, peers, history, server):
    if not raw_input: return
    if "peer=" in raw_input:
        target_id = raw_input.split("peer=")[-1].split("&")[0].strip()
    else:
        target_id = raw_input.strip()

    if not _valid_username(target_id):
        st.error("Некорректное имя приглашения.")
        return

    if target_id == uid:
        st.warning("Это ваша собственная ссылка!")
        return

    bundle = server.fetch_bundle(target_id)
    if not bundle:
        st.error(f"Пользователь с именем '{target_id}' не найден на сервере.")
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

if "peer" in st.query_params:
    invited_id = st.query_params["peer"]
    del st.query_params["peer"]
    process_invite(invited_id, uid, messenger, peers, history, server)

# ---------- ПОЛУЧЕНИЕ СООБЩЕНИЙ ----------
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
        except:
            pass

        with st.expander("🖥️ Сервер (Сброс) - Админ"):
            if st.button("🗑️ Очистить базу данных", type="primary", use_container_width=True):
                try:
                    server.clear_db()
                    for f in os.listdir(STATE_DIR):
                        os.remove(os.path.join(STATE_DIR, f))
                    st.query_params.clear()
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

        if st.button("🚪 Выйти / Сменить имя"):
            st.query_params.clear()
            st.session_state.clear()
            st.rerun()

    st.subheader("💬 Ваши чаты")

    if "active_peer" not in st.session_state:
        st.session_state.active_peer = peers[0] if peers else None

    if not peers:
        st.info("Нет чатов.")
    else:
        for p in peers:
            is_active = (st.session_state.active_peer == p)
            btn_type = "primary" if is_active else "secondary"
            if st.button(f"👤 {p}", key=f"btn_{p}", use_container_width=True, type=btn_type):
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
        new_link = st.text_input("Вставьте ссылку от друга", placeholder="https://...?peer=alex")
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
