"""app.py — E2EE-мессенджер с приглашениями по ссылке."""
import json, os, time, random

import streamlit as st
from streamlit_autorefresh import st_autorefresh

from client.messenger import Messenger, SecurityError, WireMessage
from server.relay import RelayServer

# ---------- persisted client state ----------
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
    with open(_path(uid), "w") as f:
        json.dump({
            "messenger": messenger.to_dict(),
            "history": {p: [list(x) for x in h] for p, h in history.items()},
            "peers": peers,
        }, f)

# Единая проверка «6-значный цифровой ID»
def _valid_uid(value) -> bool:
    return bool(value) and isinstance(value, str) and value.isdigit() and len(value) == 6

def process_invite(raw_input, uid, messenger, peers, history, server):
    if not raw_input: return

    # Умный парсинг: если вставили целую ссылку (http://...?peer=123456), вытаскиваем только ID
    if "peer=" in raw_input:
        target_id = raw_input.split("peer=")[-1].split("&")[0].strip()
    else:
        target_id = raw_input.strip()

    # Валидация ID до обращения к серверу
    if not _valid_uid(target_id):
        st.error("Некорректный ID приглашения. Нужен 6-значный цифровой код (например: 123456).")
        return

    if target_id == uid:
        st.warning("Это ваша собственная ссылка!")
        return

    bundle = server.fetch_bundle(target_id)
    if not bundle:
        st.error("Пользователь с таким ID не найден на сервере.")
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

# ---------- identity (URL-persisted) ----------
uid = st.query_params.get("uid")
# Защита от мусорного uid в URL (?uid=abc, ?uid=../../etc/passwd)
if not _valid_uid(uid):
    uid = str(random.randint(100000, 999999))
    st.query_params["uid"] = uid
    st.rerun()

server = RelayServer()

# ---------- messenger state ----------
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

# Отправляем пульс (я онлайн) и публикуем ключи на сервер
server.heartbeat(uid)
server.publish_bundle(uid, messenger.publish_bundle())

# Обработка перехода по прямой ссылке (?peer=123456)
if "peer" in st.query_params:
    invited_id = st.query_params["peer"]
    del st.query_params["peer"]
    process_invite(invited_id, uid, messenger, peers, history, server)

# ---------- poll incoming ----------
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
            st.warning(f"Ошибка пакета: {e}")
    save_client_state(uid, messenger, history, peers)
    st.rerun()

# ---------- sidebar ----------
with st.sidebar:
    st.title("🔒 SecureChat")

    stats = server.stats()
    col1, col2 = st.columns(2)
    col1.metric("Всего", stats["total"])
    col2.metric("Онлайн", stats["online"])

    with st.expander("🖥️ Сервер (Сброс)"):
        st.write(f"В очереди: **{stats['pending']}**")
        st.caption("Сервер видит только шифротекст.")
        if st.button("🗑️ Очистить базу данных", type="primary", use_container_width=True):
            server.clear_db()
            for f in os.listdir(STATE_DIR):
                os.remove(os.path.join(STATE_DIR, f))
            st.query_params.clear()
            st.rerun()

    # ⚠️ ОБНОВЛЕННЫЙ БЛОК ПРОФИЛЯ (С ПРЕДУПРЕЖДЕНИЕМ)
    with st.expander("🪪 Мой профиль и ссылка", expanded=True):
        st.caption(f"Ваш цифровой ID: **{uid}**")
        st.caption(f"🔑 Отпечаток: `{messenger.my_fingerprint()[:16]}…`")

        st.error("⚠️ **ВНИМАНИЕ!** Не копируйте ссылку из адресной строки браузера! "
                 "В ней содержится ваш `?uid=...`. Если вы отправите её другу, он зайдет под ВАШИМ аккаунтом.")

        st.success("✅ **Как правильно пригласить друга:**\n"
                   "Скопируйте адрес этого сайта (без знаков вопроса) и добавьте в конец код ниже.\n\n"
                   f"Например: `https://ваш-сайт.streamlit.app/?peer={uid}`")

        st.text_input("Параметр для ссылки (нажмите, чтобы скопировать):",
                      value=f"?peer={uid}",
                      disabled=True,
                      key="share_url")

    st.subheader("💬 Ваши чаты")

    if "active_peer" not in st.session_state:
        st.session_state.active_peer = peers[0] if peers else None

    if not peers:
        st.info("Нет чатов. Добавьте друга на главном экране.")
    else:
        for p in peers:
            is_active = (st.session_state.active_peer == p)
            btn_type = "primary" if is_active else "secondary"
            if st.button(f"👤 {p}", key=f"btn_{p}", use_container_width=True, type=btn_type):
                st.session_state.active_peer = p
                st.rerun()

# ---------- main ----------
active = st.session_state.get("active_peer")

if not active and peers:
    st.session_state.active_peer = peers[0]
    active = peers[0]

# ЭКРАН ПРИВЕТСТВИЯ (если нет ни одного чата)
if not active:
    st.title("👋 Добро пожаловать в SecureChat")
    st.markdown("Этот мессенджер использует **сквозное шифрование**. Сервер не видит ваши сообщения.")

    st.divider()
    st.subheader("Начать новый чат")

    col1, col2 = st.columns([3, 1])
    with col1:
        new_link = st.text_input("Вставьте ссылку друга (или его ID)",
                                 placeholder="https://...?peer=123456",
                                 label_visibility="collapsed")
    with col2:
        if st.button("Подключиться", use_container_width=True, type="primary"):
            process_invite(new_link, uid, messenger, peers, history, server)

    st.divider()
    with st.expander("Как это работает?"):
        st.markdown("""
        1. Скопируйте **свою ссылку** (в левом меню, в блоке «Мой профиль»).
        2. Отправьте её другу по любому другому каналу связи (Telegram, WhatsApp).
        3. Друг откроет её у себя, и вы сможете общаться.
        4. Или наоборот — попросите ссылку у друга и вставьте её в поле выше.
        """)

# ЭКРАН ЧАТА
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
            # Защита релея от переполнения
            if server.stats().get("pending", 0) > 10000:
                st.error("Сервер перегружен очередью сообщений. Попробуйте позже.")
            else:
                wire = messenger.send(active, prompt)
                server.deliver(wire.serialize())
                history.setdefault(active, []).append(("out", prompt, time.time()))
                save_client_state(uid, messenger, history, peers)
                st.rerun()
        except SecurityError as e:
            st.error(str(e))

# Автообновление (пульс) каждые 2 сек
st_autorefresh(interval=2000, key="poll")
