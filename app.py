"""مرسال: تطبيق محادثات فورية (FastAPI + SQLite + WebSocket).

التشغيل:  python app.py   ثم افتح  http://127.0.0.1:8000
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.datastructures import UploadFile

BASE = Path(__file__).resolve().parent
DATA = Path(os.getenv("MERSAL_DATA", BASE / "data"))
UPLOADS = DATA / "uploads"
UPLOADS.mkdir(parents=True, exist_ok=True)

COOKIE = "mersal_session"
SESSION_DAYS = 30
MAX_UPLOAD = 16 * 1024 * 1024

# مفتاح سري يتولد مرة واحدة ويُستخدم في تشفير أكواد التحقق
_key_file = DATA / "secret.key"
if not _key_file.exists():
    _key_file.write_bytes(secrets.token_bytes(32))
SECRET = _key_file.read_bytes()

# ───────────────────────────── قاعدة البيانات ─────────────────────────────
db = sqlite3.connect(DATA / "mersal.db", check_same_thread=False, isolation_level=None)
db.row_factory = sqlite3.Row
db.executescript("""
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, phone TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  about TEXT NOT NULL DEFAULT '', avatar TEXT, pin_hash TEXT, pin_fails INTEGER NOT NULL DEFAULT 0,
  pin_locked REAL NOT NULL DEFAULT 0, created_at REAL, last_seen REAL, terms_at REAL);
CREATE TABLE IF NOT EXISTS otps(
  phone TEXT PRIMARY KEY, code_hash TEXT, expires REAL, attempts INTEGER,
  last_sent REAL, window_start REAL, sent_count INTEGER);
CREATE TABLE IF NOT EXISTS tickets(
  token_hash TEXT PRIMARY KEY, phone TEXT, step TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER, expires REAL);
CREATE TABLE IF NOT EXISTS chats(
  id INTEGER PRIMARY KEY, is_group INTEGER NOT NULL, title TEXT, direct_key TEXT UNIQUE,
  created_by INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS members(
  chat_id INTEGER, user_id INTEGER, is_admin INTEGER NOT NULL DEFAULT 0,
  read_id INTEGER NOT NULL DEFAULT 0, delivered_id INTEGER NOT NULL DEFAULT 0,
  floor_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(chat_id, user_id));
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT, chat_id INTEGER, sender_id INTEGER, kind TEXT,
  text TEXT NOT NULL DEFAULT '', file_id TEXT, reply_to INTEGER, forwarded INTEGER NOT NULL DEFAULT 0,
  created_at REAL, edited INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, id);
CREATE TABLE IF NOT EXISTS hidden(message_id INTEGER, user_id INTEGER, PRIMARY KEY(message_id, user_id));
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, owner_id INTEGER, name TEXT, mime TEXT, size INTEGER, created_at REAL);
CREATE TABLE IF NOT EXISTS blocks(user_id INTEGER, blocked_id INTEGER, PRIMARY KEY(user_id, blocked_id));
CREATE TABLE IF NOT EXISTS statuses(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, file_id TEXT, color TEXT, created_at REAL);
CREATE TABLE IF NOT EXISTS status_views(status_id INTEGER, viewer_id INTEGER, PRIMARY KEY(status_id, viewer_id));
""")


def rows(sql, *args):
    return db.execute(sql, args).fetchall()


def one(sql, *args):
    return db.execute(sql, args).fetchone()


def run(sql, *args):
    return db.execute(sql, args)


def now():
    return time.time()


# ───────────────────────────── أدوات الأمان ─────────────────────────────
ARABIC_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")


def digits(value: str) -> str:
    return (value or "").translate(ARABIC_DIGITS).strip()


def clean_phone(phone: str) -> str:
    phone = re.sub(r"[\s\-()]", "", digits(phone))
    if not re.fullmatch(r"\+[1-9]\d{7,14}", phone):
        raise HTTPException(400, "رقم الموبايل غير صحيح")
    return phone


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def otp_hash(phone: str, code: str) -> str:
    return hmac.new(SECRET, f"{phone}:{code}".encode(), hashlib.sha256).hexdigest()


def hash_pin(pin: str) -> str:
    salt = secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(pin.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def check_pin(user, pin: str):
    """يتأكد من رمز PIN مع قفل 15 دقيقة بعد 5 محاولات خاطئة."""
    if user["pin_locked"] > now():
        raise HTTPException(429, "الحساب مقفول مؤقتاً، حاول بعد 15 دقيقة")
    salt, expected = user["pin_hash"].split(":")
    actual = hashlib.scrypt(digits(pin).encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()
    if not hmac.compare_digest(actual, expected):
        fails = user["pin_fails"] + 1
        locked = now() + 900 if fails >= 5 else 0
        run("UPDATE users SET pin_fails=?, pin_locked=? WHERE id=?", fails % 5, locked, user["id"])
        raise HTTPException(400, "رمز PIN غير صحيح")
    run("UPDATE users SET pin_fails=0, pin_locked=0 WHERE id=?", user["id"])


def valid_pin(pin: str) -> str:
    pin = digits(pin)
    if not re.fullmatch(r"\d{6}", pin):
        raise HTTPException(400, "رمز PIN لازم يكون 6 أرقام")
    return pin


_hits: dict = {}


def rate_limit(key: str, limit: int, window: int):
    recent = [t for t in _hits.get(key, []) if t > now() - window]
    if len(recent) >= limit:
        raise HTTPException(429, "محاولات كتير، استنى شوية")
    recent.append(now())
    _hits[key] = recent


def send_sms(phone: str, code: str):
    """يرسل الكود SMS عبر Twilio لو متغيرات البيئة موجودة، وإلا يطبعه في الطرفية."""
    sid, token, sender = (os.getenv(k) for k in ("TWILIO_SID", "TWILIO_TOKEN", "TWILIO_FROM"))
    if not (sid and token and sender):
        print(f"\n>>> [Mersal OTP]  {phone}   code: {code}\n", flush=True)
        return
    body = urllib.parse.urlencode({"To": phone, "From": sender, "Body": f"Mersal code: {code}"}).encode()
    req = urllib.request.Request(f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json", body)
    req.add_header("Authorization", "Basic " + base64.b64encode(f"{sid}:{token}".encode()).decode())
    urllib.request.urlopen(req, timeout=15).close()


def session_user(token: Optional[str]):
    if not token:
        return None
    return one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
               "WHERE s.token_hash=? AND s.expires>?", sha(token), now())


def current_user(request: Request):
    user = session_user(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "سجّل الدخول الأول")
    return user


def start_session(request: Request, response: Response, user_id: int):
    token = secrets.token_urlsafe(32)
    run("INSERT INTO sessions VALUES(?,?,?)", sha(token), user_id, now() + SESSION_DAYS * 86400)
    secure = request.url.scheme == "https" or os.getenv("COOKIE_SECURE") == "1"
    response.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400,
                        httponly=True, samesite="strict", secure=secure)


def same_origin(headers) -> bool:
    origin = headers.get("origin")
    return not origin or urllib.parse.urlsplit(origin).netloc == headers.get("host")


# ───────────────────────────── الاتصال اللحظي ─────────────────────────────
class Hub:
    def __init__(self):
        self.users: dict = {}  # user_id -> {websocket: token_hash}

    def online(self, uid):
        return uid in self.users

    def drop(self, uid, ws):
        socks = self.users.get(uid, {})
        socks.pop(ws, None)
        if not socks:
            self.users.pop(uid, None)

    async def send(self, uid, data, skip=None):
        for ws in list(self.users.get(uid, {})):
            if ws is skip:
                continue
            try:
                await ws.send_json(data)
            except Exception:
                self.drop(uid, ws)

    async def kick(self, uid, token_hash=None):
        for ws, th in list(self.users.get(uid, {}).items()):
            if token_hash is None or th == token_hash:
                try:
                    await ws.close(code=4401)
                except Exception:
                    pass


hub = Hub()


# ───────────────────────────── دوال المحادثات ─────────────────────────────
def is_blocked(a, b) -> bool:
    return bool(one("SELECT 1 FROM blocks WHERE (user_id=? AND blocked_id=?) OR (user_id=? AND blocked_id=?)",
                    a, b, b, a))


def shares_with(owner, viewer) -> bool:
    """خصوصية: آخر ظهور والحالة يظهروا بس لمن راسلته قبل كده."""
    if owner == viewer:
        return True
    a, b = sorted((owner, viewer))
    return not is_blocked(owner, viewer) and bool(one(
        "SELECT 1 FROM chats c JOIN messages m ON m.chat_id=c.id "
        "WHERE c.direct_key=? AND m.sender_id=? LIMIT 1", f"{a}:{b}", owner))


def public_user(u, viewer):
    visible = shares_with(u["id"], viewer)
    return {"id": u["id"], "phone": u["phone"], "name": u["name"], "about": u["about"],
            "avatar": u["avatar"], "online": visible and hub.online(u["id"]),
            "last_seen": u["last_seen"] if visible else None}


def membership(chat_id, uid):
    m = one("SELECT * FROM members WHERE chat_id=? AND user_id=?", chat_id, uid)
    if not m:
        raise HTTPException(404, "المحادثة غير موجودة")
    return m


def member_ids(chat_id):
    return [r["user_id"] for r in rows("SELECT user_id FROM members WHERE chat_id=?", chat_id)]


def max_message_id(chat_id):
    return one("SELECT COALESCE(MAX(id),0) n FROM messages WHERE chat_id=?", chat_id)["n"]


VISIBLE = "id>? AND id NOT IN (SELECT message_id FROM hidden WHERE user_id=?)"


def visible_message(message_id, uid):
    msg = one("SELECT * FROM messages WHERE id=?", message_id)
    if msg:
        m = one("SELECT floor_id FROM members WHERE chat_id=? AND user_id=?", msg["chat_id"], uid)
        hidden = one("SELECT 1 FROM hidden WHERE message_id=? AND user_id=?", message_id, uid)
        if m and msg["id"] > m["floor_id"] and not hidden:
            return msg
    return None


def message_view(msg, viewer):
    sender = one("SELECT name FROM users WHERE id=?", msg["sender_id"])
    data = {k: msg[k] for k in ("id", "chat_id", "sender_id", "kind", "text", "created_at")}
    data.update(sender_name=sender["name"], edited=bool(msg["edited"]), deleted=bool(msg["deleted"]),
                forwarded=bool(msg["forwarded"]), file=None, reply=None)
    if msg["file_id"]:
        f = one("SELECT id,name,mime,size FROM files WHERE id=?", msg["file_id"])
        data["file"] = dict(f) if f else None
    if msg["reply_to"] and not msg["deleted"]:
        r = visible_message(msg["reply_to"], viewer)
        if r:
            who = one("SELECT name FROM users WHERE id=?", r["sender_id"])["name"]
            data["reply"] = {"id": r["id"], "sender_name": who, "kind": r["kind"],
                             "text": r["text"][:120], "deleted": bool(r["deleted"])}
    return data


def receipts(chat_id, uid):
    r = one("SELECT MIN(delivered_id) d, MIN(read_id) r FROM members WHERE chat_id=? AND user_id!=?",
            chat_id, uid)
    return {"delivered_upto": r["d"] or 0, "read_upto": r["r"] or 0}


async def push_receipts(chat_id):
    for uid in member_ids(chat_id):
        await hub.send(uid, {"type": "receipts", "chat_id": chat_id, **receipts(chat_id, uid)})


def chat_view(chat_id, uid):
    me = membership(chat_id, uid)
    chat = one("SELECT * FROM chats WHERE id=?", chat_id)
    last = one(f"SELECT * FROM messages WHERE chat_id=? AND {VISIBLE} ORDER BY id DESC LIMIT 1",
               chat_id, me["floor_id"], uid)
    unread = one(f"SELECT COUNT(*) n FROM messages WHERE chat_id=? AND {VISIBLE} "
                 "AND id>? AND sender_id!=? AND kind!='system'",
                 chat_id, me["floor_id"], uid, me["read_id"], uid)["n"]
    members = rows("SELECT u.*, m.is_admin FROM members m JOIN users u ON u.id=m.user_id "
                   "WHERE m.chat_id=? ORDER BY u.name", chat_id)
    data = {"id": chat_id, "is_group": bool(chat["is_group"]), "title": chat["title"], "avatar": None,
            "unread": unread, "last": message_view(last, uid) if last else None,
            "sort": last["created_at"] if last else chat["created_at"], "is_admin": bool(me["is_admin"]),
            "members": [{**public_user(u, uid), "is_admin": bool(u["is_admin"])} for u in members],
            **receipts(chat_id, uid)}
    if not chat["is_group"]:
        peer = next(u for u in data["members"] if u["id"] != uid)
        data.update(title=peer["name"], avatar=peer["avatar"], peer=peer,
                    blocked_by_me=bool(one("SELECT 1 FROM blocks WHERE user_id=? AND blocked_id=?",
                                           uid, peer["id"])))
    return data


async def refresh(chat_id, extra=()):
    for uid in set(member_ids(chat_id)) | set(extra):
        await hub.send(uid, {"type": "refresh", "chat_id": chat_id})


async def post_message(chat_id, sender_id, kind, text="", file_id=None, reply_to=None, forwarded=0):
    mid = run("INSERT INTO messages(chat_id,sender_id,kind,text,file_id,reply_to,forwarded,created_at) "
              "VALUES(?,?,?,?,?,?,?,?)",
              chat_id, sender_id, kind, text, file_id, reply_to, forwarded, now()).lastrowid
    run("UPDATE members SET read_id=?, delivered_id=? WHERE chat_id=? AND user_id=?",
        mid, mid, chat_id, sender_id)
    msg = one("SELECT * FROM messages WHERE id=?", mid)
    for uid in member_ids(chat_id):
        if uid != sender_id and hub.online(uid):
            run("UPDATE members SET delivered_id=? WHERE chat_id=? AND user_id=?", mid, chat_id, uid)
        await hub.send(uid, {"type": "message", "chat_id": chat_id, "message": message_view(msg, uid)})
    await push_receipts(chat_id)
    return message_view(msg, sender_id)


# ───────────────────────────── التطبيق ─────────────────────────────
app = FastAPI(title="Mersal", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not same_origin(request.headers):
            return JSONResponse({"detail": "طلب مرفوض"}, 403)
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_UPLOAD + 64 * 1024:
            return JSONResponse({"detail": "الملف أكبر من 16 ميجا"}, 413)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; "
        "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


class PhoneIn(BaseModel):
    phone: str


class VerifyIn(BaseModel):
    phone: str
    code: str


class PinLoginIn(BaseModel):
    ticket: str
    pin: str


class RegisterIn(BaseModel):
    ticket: str
    name: str
    about: str = ""
    pin: str = ""
    accept_terms: bool = False


# ── تسجيل الدخول ──
@app.post("/api/auth/request")
async def request_code(body: PhoneIn, request: Request):
    phone = clean_phone(body.phone)
    rate_limit(f"otp-ip:{request.client.host}", 15, 3600)
    old = one("SELECT * FROM otps WHERE phone=?", phone)
    start, count = now(), 0
    if old:
        if now() - old["last_sent"] < 60:
            raise HTTPException(429, "استنى دقيقة قبل طلب كود جديد")
        if now() - old["window_start"] < 3600:
            start, count = old["window_start"], old["sent_count"]
            if count >= 5:
                raise HTTPException(429, "وصلت للحد الأقصى، حاول بعد ساعة")
    code = f"{secrets.randbelow(1_000_000):06d}"
    try:
        await asyncio.to_thread(send_sms, phone, code)
    except Exception as exc:
        print("SMS error:", exc)
        raise HTTPException(502, "تعذر إرسال الرسالة، حاول تاني")
    run("INSERT OR REPLACE INTO otps VALUES(?,?,?,?,?,?,?)",
        phone, otp_hash(phone, code), now() + 300, 0, now(), start, count + 1)
    return {"ok": True, "sms": bool(os.getenv("TWILIO_SID"))}


@app.post("/api/auth/verify")
async def verify_code(body: VerifyIn, request: Request, response: Response):
    phone = clean_phone(body.phone)
    otp = one("SELECT * FROM otps WHERE phone=?", phone)
    if not otp or otp["expires"] < now() or otp["attempts"] >= 5:
        raise HTTPException(400, "الكود انتهى، اطلب كود جديد")
    if not hmac.compare_digest(otp["code_hash"], otp_hash(phone, digits(body.code))):
        run("UPDATE otps SET attempts=attempts+1 WHERE phone=?", phone)
        raise HTTPException(400, "الكود غير صحيح")
    run("UPDATE otps SET expires=0 WHERE phone=?", phone)  # الكود يُستخدم مرة واحدة
    user = one("SELECT * FROM users WHERE phone=?", phone)
    if user and not user["pin_hash"]:
        start_session(request, response, user["id"])
        return {"step": "done"}
    step = "pin" if user else "profile"
    ticket = secrets.token_urlsafe(32)
    run("INSERT INTO tickets VALUES(?,?,?,?)", sha(ticket), phone, step, now() + 600)
    return {"step": step, "ticket": ticket}


def use_ticket(ticket: str, step: str):
    t = one("SELECT * FROM tickets WHERE token_hash=? AND step=? AND expires>?", sha(ticket), step, now())
    if not t:
        raise HTTPException(400, "انتهت المهلة، ابدأ من الأول")
    return t


@app.post("/api/auth/pin")
async def pin_login(body: PinLoginIn, request: Request, response: Response):
    t = use_ticket(body.ticket, "pin")
    user = one("SELECT * FROM users WHERE phone=?", t["phone"])
    check_pin(user, body.pin)
    run("DELETE FROM tickets WHERE token_hash=?", t["token_hash"])
    start_session(request, response, user["id"])
    return {"step": "done"}


@app.post("/api/auth/register")
async def register(body: RegisterIn, request: Request, response: Response):
    t = use_ticket(body.ticket, "profile")
    name = body.name.strip()
    if not 2 <= len(name) <= 40:
        raise HTTPException(400, "الاسم من 2 إلى 40 حرف")
    if not body.accept_terms:
        raise HTTPException(400, "لازم توافق على شروط الاستخدام")
    pin = hash_pin(valid_pin(body.pin)) if body.pin else None
    if one("SELECT 1 FROM users WHERE phone=?", t["phone"]):
        raise HTTPException(409, "الرقم مسجل بالفعل")
    uid = run("INSERT INTO users(phone,name,about,pin_hash,created_at,last_seen,terms_at) VALUES(?,?,?,?,?,?,?)",
              t["phone"], name, body.about.strip()[:140], pin, now(), now(), now()).lastrowid
    run("DELETE FROM tickets WHERE token_hash=?", t["token_hash"])
    start_session(request, response, uid)
    return {"step": "done"}


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response, user=Depends(current_user)):
    token_hash = sha(request.cookies[COOKIE])
    run("DELETE FROM sessions WHERE token_hash=?", token_hash)
    response.delete_cookie(COOKIE)
    await hub.kick(user["id"], token_hash)
    return {"ok": True}


@app.post("/api/auth/logout_all")
async def logout_all(response: Response, user=Depends(current_user)):
    run("DELETE FROM sessions WHERE user_id=?", user["id"])
    response.delete_cookie(COOKIE)
    await hub.kick(user["id"])
    return {"ok": True}


# ── الحساب ──
class ProfileIn(BaseModel):
    name: str
    about: str = ""
    avatar: Optional[str] = None


class PinIn(BaseModel):
    current: str = ""
    new: str = ""


@app.get("/api/me")
async def me(user=Depends(current_user)):
    return {"id": user["id"], "phone": user["phone"], "name": user["name"], "about": user["about"],
            "avatar": user["avatar"], "has_pin": bool(user["pin_hash"])}


@app.put("/api/me")
async def update_me(body: ProfileIn, user=Depends(current_user)):
    name = body.name.strip()
    if not 2 <= len(name) <= 40:
        raise HTTPException(400, "الاسم من 2 إلى 40 حرف")
    if body.avatar and body.avatar != user["avatar"] and not one(
            "SELECT 1 FROM files WHERE id=? AND owner_id=? AND mime LIKE 'image/%'", body.avatar, user["id"]):
        raise HTTPException(400, "صورة غير صالحة")
    run("UPDATE users SET name=?, about=?, avatar=? WHERE id=?",
        name, body.about.strip()[:140], body.avatar, user["id"])
    return {"ok": True}


@app.put("/api/me/pin")
async def set_pin(body: PinIn, user=Depends(current_user)):
    if user["pin_hash"]:
        check_pin(user, body.current)
    run("UPDATE users SET pin_hash=? WHERE id=?",
        hash_pin(valid_pin(body.new)) if body.new else None, user["id"])
    return {"ok": True}


@app.post("/api/users/{other}/block")
async def block(other: int, user=Depends(current_user)):
    if other == user["id"] or not one("SELECT 1 FROM users WHERE id=?", other):
        raise HTTPException(400, "غير ممكن")
    run("INSERT OR IGNORE INTO blocks VALUES(?,?)", user["id"], other)
    await hub.send(user["id"], {"type": "refresh"})
    return {"ok": True}


@app.delete("/api/users/{other}/block")
async def unblock(other: int, user=Depends(current_user)):
    run("DELETE FROM blocks WHERE user_id=? AND blocked_id=?", user["id"], other)
    await hub.send(user["id"], {"type": "refresh"})
    return {"ok": True}


# ── المحادثات والمجموعات ──
class GroupIn(BaseModel):
    title: str
    phones: list[str]


def find_user(phone: str, requester: int):
    rate_limit(f"lookup:{requester}", 60, 60)
    found = one("SELECT * FROM users WHERE phone=?", clean_phone(phone))
    if not found:
        raise HTTPException(404, f"الرقم {digits(phone)} مش مسجل في مرسال")
    return found


@app.get("/api/chats")
async def list_chats(user=Depends(current_user)):
    ids = rows("SELECT c.id FROM members m JOIN chats c ON c.id=m.chat_id WHERE m.user_id=? AND "
               "(c.is_group=1 OR c.created_by=? OR EXISTS(SELECT 1 FROM messages x WHERE x.chat_id=c.id))",
               user["id"], user["id"])
    return sorted((chat_view(r["id"], user["id"]) for r in ids), key=lambda c: -c["sort"])


@app.post("/api/chats/direct")
async def direct_chat(body: PhoneIn, user=Depends(current_user)):
    other = find_user(body.phone, user["id"])
    if other["id"] == user["id"]:
        raise HTTPException(400, "ده رقمك إنت")
    a, b = sorted((user["id"], other["id"]))
    key = f"{a}:{b}"
    chat = one("SELECT id FROM chats WHERE direct_key=?", key)
    if chat:
        if not max_message_id(chat["id"]):  # محادثة فاضية: نظهرها لصاحب الطلب
            run("UPDATE chats SET created_by=? WHERE id=?", user["id"], chat["id"])
        return {"id": chat["id"]}
    cid = run("INSERT INTO chats(is_group,direct_key,created_by,created_at) VALUES(0,?,?,?)",
              key, user["id"], now()).lastrowid
    for uid in (a, b):
        run("INSERT INTO members(chat_id,user_id) VALUES(?,?)", cid, uid)
    return {"id": cid}


@app.post("/api/chats/group")
async def create_group(body: GroupIn, user=Depends(current_user)):
    title = body.title.strip()
    if not 1 <= len(title) <= 50 or not 1 <= len(body.phones) <= 100:
        raise HTTPException(400, "اكتب اسم المجموعة ورقم عضو واحد على الأقل")
    others = {u["id"] for u in (find_user(p, user["id"]) for p in body.phones)} - {user["id"]}
    others = {uid for uid in others if not is_blocked(uid, user["id"])}
    cid = run("INSERT INTO chats(is_group,title,created_by,created_at) VALUES(1,?,?,?)",
              title, user["id"], now()).lastrowid
    run("INSERT INTO members(chat_id,user_id,is_admin) VALUES(?,?,1)", cid, user["id"])
    for uid in others:
        run("INSERT INTO members(chat_id,user_id) VALUES(?,?)", cid, uid)
    await post_message(cid, user["id"], "system", f"{user['name']} أنشأ المجموعة «{title}»")
    return {"id": cid}


def admin_of_group(chat_id, uid):
    chat = one("SELECT * FROM chats WHERE id=?", chat_id)
    if not membership(chat_id, uid)["is_admin"] or not chat["is_group"]:
        raise HTTPException(403, "للمشرفين فقط")


@app.post("/api/chats/{chat_id}/members")
async def add_member(chat_id: int, body: PhoneIn, user=Depends(current_user)):
    admin_of_group(chat_id, user["id"])
    other = find_user(body.phone, user["id"])
    if is_blocked(other["id"], user["id"]):
        raise HTTPException(403, "مش ممكن تضيف العضو ده")
    if other["id"] not in member_ids(chat_id):
        top = max_message_id(chat_id)  # العضو الجديد ما يشوفش الرسائل القديمة
        run("INSERT INTO members(chat_id,user_id,read_id,delivered_id,floor_id) VALUES(?,?,?,?,?)",
            chat_id, other["id"], top, top, top)
        await post_message(chat_id, user["id"], "system", f"{user['name']} أضاف {other['name']}")
    return {"ok": True}


@app.delete("/api/chats/{chat_id}/members/{other}")
async def remove_member(chat_id: int, other: int, user=Depends(current_user)):
    membership(chat_id, user["id"])
    if not one("SELECT is_group FROM chats WHERE id=?", chat_id)["is_group"]:
        raise HTTPException(400, "دي مش مجموعة")
    if other != user["id"]:
        admin_of_group(chat_id, user["id"])
    membership(chat_id, other)
    name = one("SELECT name FROM users WHERE id=?", other)["name"]
    text = f"{name} غادر المجموعة" if other == user["id"] else f"{user['name']} أزال {name}"
    await post_message(chat_id, user["id"], "system", text)
    run("DELETE FROM members WHERE chat_id=? AND user_id=?", chat_id, other)
    if not one("SELECT 1 FROM members WHERE chat_id=? AND is_admin=1", chat_id):
        run("UPDATE members SET is_admin=1 WHERE rowid=(SELECT MIN(rowid) FROM members WHERE chat_id=?)", chat_id)
    await refresh(chat_id, extra=[other])
    return {"ok": True}


@app.post("/api/chats/{chat_id}/clear")
async def clear_chat(chat_id: int, user=Depends(current_user)):
    membership(chat_id, user["id"])
    top = max_message_id(chat_id)
    run("UPDATE members SET floor_id=?, read_id=? WHERE chat_id=? AND user_id=?", top, top, chat_id, user["id"])
    await hub.send(user["id"], {"type": "refresh", "chat_id": chat_id})
    return {"ok": True}


# ── الرسائل ──
class MessageIn(BaseModel):
    text: str = ""
    file_id: Optional[str] = None
    reply_to: Optional[int] = None


class TextIn(BaseModel):
    text: str


class ForwardIn(BaseModel):
    chat_id: int


def can_post(chat_id, uid):
    membership(chat_id, uid)
    if not one("SELECT is_group FROM chats WHERE id=?", chat_id)["is_group"]:
        if any(other != uid and is_blocked(uid, other) for other in member_ids(chat_id)):
            raise HTTPException(403, "مش ممكن ترسل رسائل في المحادثة دي (حظر)")


@app.get("/api/chats/{chat_id}/messages")
async def get_messages(chat_id: int, before: int = 0, user=Depends(current_user)):
    floor = membership(chat_id, user["id"])["floor_id"]
    found = rows(f"SELECT * FROM messages WHERE chat_id=? AND {VISIBLE} AND (?=0 OR id<?) "
                 "ORDER BY id DESC LIMIT 50", chat_id, floor, user["id"], before, before)
    return [message_view(m, user["id"]) for m in reversed(found)]


@app.get("/api/chats/{chat_id}/search")
async def search(chat_id: int, q: str, user=Depends(current_user)):
    floor = membership(chat_id, user["id"])["floor_id"]
    found = rows(f"SELECT * FROM messages WHERE chat_id=? AND {VISIBLE} AND deleted=0 AND kind!='system' "
                 "AND instr(lower(text), lower(?))>0 ORDER BY id DESC LIMIT 30",
                 chat_id, floor, user["id"], q.strip()[:100])
    return [message_view(m, user["id"]) for m in found]


@app.post("/api/chats/{chat_id}/messages")
async def send_message(chat_id: int, body: MessageIn, user=Depends(current_user)):
    can_post(chat_id, user["id"])
    rate_limit(f"send:{user['id']}", 60, 30)
    text, kind = body.text.strip(), "text"
    if len(text) > 4000:
        raise HTTPException(400, "الرسالة طويلة جداً")
    if body.file_id:
        f = one("SELECT * FROM files WHERE id=? AND owner_id=?", body.file_id, user["id"])
        if not f:
            raise HTTPException(400, "ملف غير صالح")
        major = f["mime"].split("/")[0]
        kind = major if major in ("image", "video", "audio") else "file"
    elif not text:
        raise HTTPException(400, "الرسالة فاضية")
    if body.reply_to:
        original = visible_message(body.reply_to, user["id"])
        if not original or original["chat_id"] != chat_id:
            raise HTTPException(400, "رد غير صالح")
    return await post_message(chat_id, user["id"], kind, text, body.file_id, body.reply_to)


@app.post("/api/chats/{chat_id}/read")
async def mark_read(chat_id: int, user=Depends(current_user)):
    membership(chat_id, user["id"])
    top = max_message_id(chat_id)
    run("UPDATE members SET read_id=?, delivered_id=? WHERE chat_id=? AND user_id=?",
        top, top, chat_id, user["id"])
    await push_receipts(chat_id)
    return {"ok": True}


def own_message(message_id, uid):
    msg = visible_message(message_id, uid)
    if not msg or msg["sender_id"] != uid or msg["deleted"] or msg["kind"] == "system":
        raise HTTPException(403, "غير مسموح")
    return msg


async def broadcast_update(message_id):
    msg = one("SELECT * FROM messages WHERE id=?", message_id)
    for uid in member_ids(msg["chat_id"]):
        if visible_message(message_id, uid):
            await hub.send(uid, {"type": "message_update", "chat_id": msg["chat_id"],
                                 "message": message_view(msg, uid)})


@app.put("/api/messages/{message_id}")
async def edit_message(message_id: int, body: TextIn, user=Depends(current_user)):
    msg = own_message(message_id, user["id"])
    can_post(msg["chat_id"], user["id"])
    text = body.text.strip()
    if msg["kind"] != "text" or msg["forwarded"] or not 0 < len(text) <= 4000:
        raise HTTPException(400, "مش ممكن تعدل الرسالة دي")
    if now() - msg["created_at"] > 900:
        raise HTTPException(400, "التعديل متاح لمدة 15 دقيقة بس")
    run("UPDATE messages SET text=?, edited=1 WHERE id=?", text, message_id)
    await broadcast_update(message_id)
    return {"ok": True}


@app.delete("/api/messages/{message_id}")
async def delete_message(message_id: int, everyone: bool = False, user=Depends(current_user)):
    if everyone:
        msg = own_message(message_id, user["id"])
        run("UPDATE messages SET deleted=1, text='', file_id=NULL, reply_to=NULL WHERE id=?", message_id)
        fid = msg["file_id"]
        if fid and not one("SELECT 1 FROM messages WHERE file_id=? UNION SELECT 1 FROM users WHERE avatar=? "
                           "UNION SELECT 1 FROM statuses WHERE file_id=?", fid, fid, fid):
            run("DELETE FROM files WHERE id=?", fid)
            (UPLOADS / fid).unlink(missing_ok=True)
        await broadcast_update(message_id)
    else:
        msg = visible_message(message_id, user["id"])
        if not msg:
            raise HTTPException(404, "الرسالة غير موجودة")
        run("INSERT INTO hidden VALUES(?,?)", message_id, user["id"])
        await hub.send(user["id"], {"type": "refresh", "chat_id": msg["chat_id"]})
    return {"ok": True}


@app.post("/api/messages/{message_id}/forward")
async def forward(message_id: int, body: ForwardIn, user=Depends(current_user)):
    msg = visible_message(message_id, user["id"])
    if not msg or msg["deleted"] or msg["kind"] == "system":
        raise HTTPException(404, "الرسالة غير موجودة")
    can_post(body.chat_id, user["id"])
    rate_limit(f"send:{user['id']}", 60, 30)
    return await post_message(body.chat_id, user["id"], msg["kind"], msg["text"], msg["file_id"], forwarded=1)


# ── الملفات ──
def sniff(head: bytes, declared: str) -> str:
    """نحدد نوع الملف من محتواه، مش من اللي المتصفح بيقوله."""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    major = "audio" if declared.startswith("audio/") else "video"
    if head.startswith(b"\x1a\x45\xdf\xa3"):
        return f"{major}/webm"
    if head[4:8] == b"ftyp":
        return f"{major}/mp4"
    if head.startswith(b"OggS"):
        return "audio/ogg"
    if head.startswith(b"ID3") or head[:2] == b"\xff\xfb":
        return "audio/mpeg"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    return "application/octet-stream"


@app.post("/api/upload")
async def upload(request: Request, user=Depends(current_user)):
    rate_limit(f"upload:{user['id']}", 30, 60)
    form = await request.form(max_files=1, max_fields=1)
    f = form.get("file")
    if not isinstance(f, UploadFile):
        raise HTTPException(400, "مفيش ملف")
    data = await f.read(MAX_UPLOAD + 1)
    if not data or len(data) > MAX_UPLOAD:
        raise HTTPException(413, "الملف فاضي أو أكبر من 16 ميجا")
    fid = secrets.token_hex(16)
    (UPLOADS / fid).write_bytes(data)
    name = (f.filename or "file").replace("\\", "/").split("/")[-1][-120:]
    mime = sniff(data[:16], f.content_type or "")
    run("INSERT INTO files VALUES(?,?,?,?,?,?)", fid, user["id"], name, mime, len(data), now())
    return {"id": fid, "name": name, "mime": mime, "size": len(data)}


def can_read_file(fid, uid) -> bool:
    if one("SELECT 1 FROM files WHERE id=? AND owner_id=? UNION SELECT 1 FROM users WHERE avatar=?", fid, uid, fid):
        return True
    for m in rows("SELECT id FROM messages WHERE file_id=?", fid):
        if visible_message(m["id"], uid):
            return True
    return any(shares_with(s["user_id"], uid) for s in
               rows("SELECT user_id FROM statuses WHERE file_id=? AND created_at>?", fid, now() - 86400))


@app.get("/files/{fid}")
async def get_file(fid: str, user=Depends(current_user)):
    f = one("SELECT * FROM files WHERE id=?", fid)
    if not f or not can_read_file(fid, user["id"]):
        raise HTTPException(404, "الملف غير موجود")
    inline = f["mime"].split("/")[0] in ("image", "video", "audio")
    return FileResponse(UPLOADS / fid, media_type=f["mime"], filename=f["name"],
                        content_disposition_type="inline" if inline else "attachment",
                        headers={"Cache-Control": "private, max-age=3600"})


# ── الحالة (تختفي بعد 24 ساعة) ──
class StatusIn(BaseModel):
    text: str = ""
    file_id: Optional[str] = None
    color: str = "#4f46b8"


@app.post("/api/statuses")
async def add_status(body: StatusIn, user=Depends(current_user)):
    text = body.text.strip()[:500]
    if body.file_id and not one("SELECT 1 FROM files WHERE id=? AND owner_id=? AND mime LIKE 'image/%'",
                                body.file_id, user["id"]):
        raise HTTPException(400, "الحالة تقبل صور فقط")
    if not text and not body.file_id:
        raise HTTPException(400, "الحالة فاضية")
    color = body.color if re.fullmatch(r"#[0-9a-fA-F]{6}", body.color) else "#4f46b8"
    run("INSERT INTO statuses(user_id,text,file_id,color,created_at) VALUES(?,?,?,?,?)",
        user["id"], text, body.file_id, color, now())
    return {"ok": True}


@app.get("/api/statuses")
async def get_statuses(user=Depends(current_user)):
    run("DELETE FROM statuses WHERE created_at<?", now() - 86400)
    groups: dict = {}
    for s in rows("SELECT * FROM statuses ORDER BY id"):
        owner = s["user_id"]
        if not shares_with(owner, user["id"]):
            continue
        if owner not in groups:
            u = one("SELECT * FROM users WHERE id=?", owner)
            groups[owner] = {"user_id": owner, "name": u["name"], "avatar": u["avatar"], "items": []}
        item = {k: s[k] for k in ("id", "text", "file_id", "color", "created_at")}
        item["seen"] = bool(one("SELECT 1 FROM status_views WHERE status_id=? AND viewer_id=?", s["id"], user["id"]))
        if owner == user["id"]:
            item["viewers"] = [r["name"] for r in rows(
                "SELECT u.name FROM status_views v JOIN users u ON u.id=v.viewer_id WHERE v.status_id=?", s["id"])]
        groups[owner]["items"].append(item)
    return list(groups.values())


@app.post("/api/statuses/{sid}/view")
async def view_status(sid: int, user=Depends(current_user)):
    s = one("SELECT user_id FROM statuses WHERE id=?", sid)
    if s and s["user_id"] != user["id"] and shares_with(s["user_id"], user["id"]):
        run("INSERT OR IGNORE INTO status_views VALUES(?,?)", sid, user["id"])
    return {"ok": True}


@app.delete("/api/statuses/{sid}")
async def delete_status(sid: int, user=Depends(current_user)):
    run("DELETE FROM statuses WHERE id=? AND user_id=?", sid, user["id"])
    return {"ok": True}


# ───────────────────────────── WebSocket ─────────────────────────────
async def announce_presence(uid):
    for r in rows("SELECT DISTINCT m2.user_id FROM members m1 JOIN chats c ON c.id=m1.chat_id AND c.is_group=0 "
                  "JOIN members m2 ON m2.chat_id=c.id AND m2.user_id!=m1.user_id WHERE m1.user_id=?", uid):
        if shares_with(uid, r["user_id"]):
            await hub.send(r["user_id"], {"type": "presence", "user_id": uid, "online": hub.online(uid),
                                          "last_seen": now()})


async def handle_socket_event(ws, user, data):
    uid, chat_id = user["id"], data.get("chat_id")
    if not isinstance(chat_id, int) or not one("SELECT 1 FROM members WHERE chat_id=? AND user_id=?", chat_id, uid):
        return
    others = [m for m in member_ids(chat_id) if m != uid]
    if data.get("type") == "typing":
        for other in others:
            if not is_blocked(uid, other):
                await hub.send(other, {"type": "typing", "chat_id": chat_id, "name": user["name"]})
    elif data.get("type") == "call":  # تمرير إشارات مكالمات WebRTC بين الطرفين
        action = data.get("action")
        if action not in ("offer", "answer", "ice", "reject", "busy", "end"):
            return
        if one("SELECT is_group FROM chats WHERE id=?", chat_id)["is_group"] or not others:
            return
        peer = others[0]
        signal = {k: data.get(k) for k in ("type", "chat_id", "action", "call_id", "video", "sdp", "candidate")}
        if is_blocked(uid, peer) or (action == "offer" and not hub.online(peer)):
            await ws.send_json({**signal, "action": "unavailable"})
            return
        signal["from"] = {"id": uid, "name": user["name"], "avatar": user["avatar"]}
        await hub.send(peer, signal)
        if action in ("answer", "reject"):  # أوقف الرنين في الأجهزة التانية
            await hub.send(uid, {**signal, "action": "handled"}, skip=ws)


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    token = ws.cookies.get(COOKIE)
    user = session_user(token)
    if not user or not same_origin(ws.headers):
        await ws.close(code=4401)
        return
    await ws.accept()
    uid = user["id"]
    first = not hub.online(uid)
    hub.users.setdefault(uid, {})[ws] = sha(token)
    try:
        for m in rows("SELECT chat_id FROM members WHERE user_id=?", uid):
            top = max_message_id(m["chat_id"])
            changed = run("UPDATE members SET delivered_id=? WHERE chat_id=? AND user_id=? AND delivered_id<?",
                          top, m["chat_id"], uid, top).rowcount
            if changed:
                await push_receipts(m["chat_id"])
        if first:
            await announce_presence(uid)
        while True:
            try:
                data = json.loads(await ws.receive_text())
            except ValueError:
                continue
            if isinstance(data, dict) and session_user(token):
                await handle_socket_event(ws, session_user(token), data)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.drop(uid, ws)
        if not hub.online(uid):
            run("UPDATE users SET last_seen=? WHERE id=?", now(), uid)
            await announce_presence(uid)


app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


@app.get("/")
async def index():
    return FileResponse(BASE / "static" / "index.html")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8000")),
                ws_max_size=256 * 1024)
