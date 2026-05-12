# monitor.py
import os
import secrets
import io
import hmac
import hashlib
import time
from typing import Dict, Set

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

APP_TITLE = "Baby Monitor"
app = FastAPI(title=APP_TITLE)

# Optional: force what the PHONE should use as base URL (example: http://My-PC.local:8085)
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip()

# Secret for stateless tokens (set in Docker env so tokens survive container restarts)
TOKEN_SECRET = os.environ.get("TOKEN_SECRET", "change-me-please")
TOKEN_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "86400"))  # 24h

# room_id -> set of websockets
rooms: Dict[str, Set[WebSocket]] = {}

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

if os.path.isdir("./static"):
    app.mount("/static", StaticFiles(directory="./static"), name="static")


def get_ice_servers_js() -> str:
    turn_host = os.environ.get("TURN_HOST", "").strip()
    if turn_host:
        turn_user = os.environ.get("TURN_USERNAME", "user")
        turn_pass = os.environ.get("TURN_PASSWORD", "pass")
        return f"""[
  {{ urls: "stun:stun.l.google.com:19302" }},
  {{ urls: "stun:{turn_host}:3478" }},
  {{ urls: "turn:{turn_host}:3478", username: "{turn_user}", credential: "{turn_pass}" }},
  {{ urls: "turn:{turn_host}:3478?transport=tcp", username: "{turn_user}", credential: "{turn_pass}" }}
]"""
    return """[
  { urls: "stun:stun.l.google.com:19302" },
  { urls: "stun:stun.relay.metered.ca:80" },
  {
    urls: "turn:standard.relay.metered.ca:80",
    username: "83eebabf8b4cce9d5dbcb649",
    credential: "2D7JvfkOQtBdYW3R"
  },
  {
    urls: "turn:standard.relay.metered.ca:80?transport=tcp",
    username: "83eebabf8b4cce9d5dbcb649",
    credential: "2D7JvfkOQtBdYW3R"
  },
  {
    urls: "turn:standard.relay.metered.ca:443",
    username: "83eebabf8b4cce9d5dbcb649",
    credential: "2D7JvfkOQtBdYW3R"
  },
  {
    urls: "turns:standard.relay.metered.ca:443?transport=tcp",
    username: "83eebabf8b4cce9d5dbcb649",
    credential: "2D7JvfkOQtBdYW3R"
  }
]"""


def page_shell(title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="he">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1"/>
  <title>{title}</title>
  <style>
    body {{ font-family: system-ui, Arial; margin: 16px; background: #0b1220; color: #e6eefc; direction: rtl; }}
    a {{ color: #9cc2ff; }}
    .card {{ background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.12); border-radius: 14px; padding: 14px; max-width: 980px; }}
    button {{ padding: 10px 14px; border-radius: 10px; border: 0; cursor: pointer; font-size: 16px; }}
    .row {{ display:flex; gap: 12px; flex-wrap: wrap; align-items: center; }}
    video {{ width: 100%; max-width: 980px; border-radius: 14px; background: #000; }}
    code {{ background: rgba(255,255,255,0.08); padding: 2px 6px; border-radius: 8px; word-break: break-all; }}
    .muted {{ color: rgba(230,238,252,0.75); }}
    .warn {{ color: #ffd08a; }}
    img {{ max-width: 280px; border-radius: 12px; }}
    #status {{ font-weight: bold; }}
    .ok {{ color: #7dffb3; }}
    .err {{ color: #ff7d7d; }}
  </style>
</head>
<body>
  <h2>{title}</h2>
  {body}
</body>
</html>"""


def _request_base_url(request: Request) -> str:
    forwarded_proto = request.headers.get("x-forwarded-proto")
    scheme = forwarded_proto or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host}".rstrip("/")


def public_base_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL.rstrip("/")
    return _request_base_url(request)


def host_base_url(request: Request) -> str:
    return _request_base_url(request)


def generate_token(room_id: str) -> str:
    ts = str(int(time.time()))
    msg = f"{room_id}:{ts}".encode()
    sig = hmac.new(TOKEN_SECRET.encode(), msg, hashlib.sha256).hexdigest()
    return f"{ts}.{sig}"


def validate_token(room_id: str, token: str) -> bool:
    try:
        ts_str, sig = token.split(".", 1)
        ts = int(ts_str)
    except Exception:
        return False

    if int(time.time()) - ts > TOKEN_TTL_SECONDS:
        return False

    msg = f"{room_id}:{ts}".encode()
    expected = hmac.new(TOKEN_SECRET.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    room = secrets.token_urlsafe(6)
    token = generate_token(room)
    return RedirectResponse(url=f"/room/{room}?token={token}")


# NEW: generic QR generator used by room page after it computes a full viewer URL
@app.get("/qr")
def qr_any(data: str = Query(...)):
    if len(data) > 2048:
        return Response(status_code=400, content=b"data too long")
    if not (data.startswith("http://") or data.startswith("https://")):
        return Response(status_code=400, content=b"invalid url")

    import qrcode
    buf = io.BytesIO()
    img = qrcode.make(data)
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


@app.get("/room/{room_id}", response_class=HTMLResponse)
def room_landing(room_id: str, request: Request, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Invalid room ID or token", status_code=403)

    base_public = public_base_url(request)
    base_host = host_base_url(request)

    host_url = f"{base_host}/host/{room_id}?token={token}"

    # Default viewer url: based on current base (can be localhost)
    view_url = f"{base_public}/view/{room_id}?token={token}"

    body = f"""
<div class="card">
  <p class="muted">
    במחשב לחץ Start בעמוד Host. קוד ה QR יתעדכן אוטומטית לכתובת רשת מקומית כדי שהנייד יגיע למחשב גם אם פתחת במחשב דרך localhost.
  </p>

  <div class="row">
    <div class="card" style="padding:12px; flex: 1; min-width: 280px;">
      <h3>💻 מחשב (שולח)</h3>
      <p>פתח במחשב:</p>
      <p><a href="{host_url}"><code>{host_url}</code></a></p>
    </div>

    <div class="card" style="padding:12px; flex: 1; min-width: 280px;">
      <h3>📱 נייד (צופה)</h3>
      <p>סרוק QR או פתח:</p>
      <p><a id="viewLink" href="{view_url}"><code id="viewCode">{view_url}</code></a></p>
      <img id="qrImg" alt="QR לנייד" src="/qr?data={view_url}" />
      <p id="hint" class="muted" style="margin-top:10px;"></p>
    </div>
  </div>

  <p class="warn">
    ⚠️ שמור את הקישור בסוד. כל מי שיש לו אותו יכול לצפות בשידור.
  </p>
</div>

<script>
  const ROOM_ID = {room_id!r};
  const TOKEN   = {token!r};

  const viewLink = document.getElementById('viewLink');
  const viewCode = document.getElementById('viewCode');
  const qrImg = document.getElementById('qrImg');
  const hint = document.getElementById('hint');

  function isPrivateIp(ip) {{
    return /^10\\./.test(ip)
      || /^192\\.168\\./.test(ip)
      || /^172\\.(1[6-9]|2\\d|3[0-1])\\./.test(ip);
  }}

  function setViewerHost(hostname) {{
    const proto = window.location.protocol;
    const port  = window.location.port ? `:${{window.location.port}}` : '';
    const full  = `${{proto}}//${{hostname}}${{port}}/view/${{ROOM_ID}}?token=${{TOKEN}}`;

    viewLink.href = full;
    viewCode.textContent = full;
    qrImg.src = `/qr?data=${{encodeURIComponent(full)}}`;
  }}

  // If PUBLIC_BASE_URL env was used and is already correct, do nothing
  // If the current host isn't localhost, just use it
  const currentHost = window.location.hostname;
  if (currentHost && currentHost !== 'localhost' && currentHost !== '127.0.0.1') {{
    setViewerHost(currentHost);
  }} else {{
    hint.textContent = "מנסה לזהות כתובת רשת מקומית אוטומטית...";

    const pc = new RTCPeerConnection({{ iceServers: [] }});
    pc.createDataChannel('x');
    const found = new Set();

    pc.onicecandidate = (ev) => {{
      if (!ev.candidate || !ev.candidate.candidate) return;
      const cand = ev.candidate.candidate;

      const m = cand.match(/\\b(\\d{{1,3}}(?:\\.\\d{{1,3}}){{3}})\\b/);
      if (!m) return;

      const ip = m[1];
      if (!isPrivateIp(ip) || found.has(ip)) return;

      found.add(ip);
      setViewerHost(ip);
      hint.textContent = `זוהתה כתובת רשת: ${{ip}}. ה QR עודכן.`;
    }};

    pc.createOffer()
      .then(o => pc.setLocalDescription(o))
      .catch(() => {{
        hint.textContent = "לא הצלחתי לזהות IP אוטומטית. אם זה קורה, פתח במחשב את האתר דרך כתובת ה IP של המחשב.";
      }});

    setTimeout(() => {{
      try {{ pc.close(); }} catch(e) {{}}
      if (!found.size) {{
        hint.textContent = "לא זוהתה כתובת רשת אוטומטית. אם זה קורה, פתח במחשב את האתר דרך כתובת ה IP של המחשב.";
      }}
    }}, 4000);
  }}
</script>
"""
    return page_shell(f"{APP_TITLE} חיבור", body)


@app.get("/host/{room_id}", response_class=HTMLResponse)
def host_page(room_id: str, request: Request, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Unauthorized", status_code=401)

    ice_servers = get_ice_servers_js()

    body = f"""
<div class="card">
  <p class="muted">
    לחץ Start, אשר מצלמה ומיקרופון. אחרי זה פתח את עמוד הצופה בנייד.
  </p>
  <div class="row">
    <button id="startBtn" onclick="start()">Start</button>
    <span class="muted">Room: <code>{room_id}</code></span>
    <span id="status" class="muted">ממתין</span>
  </div>
</div>
<br/>
<video id="localVideo" autoplay playsinline muted></video>

<script>
const ROOM_ID  = {room_id!r};
const TOKEN    = {token!r};
const ICE      = {ice_servers};

const statusEl = document.getElementById('status');
const startBtn = document.getElementById('startBtn');
const localVideo = document.getElementById('localVideo');

let ws, pc, localStream;

function setStatus(t, cls) {{
  statusEl.textContent = t;
  statusEl.className = cls || 'muted';
}}

function wsUrl() {{
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  return `${{proto}}://${{location.host}}/ws/${{ROOM_ID}}?token=${{TOKEN}}`;
}}

function makePeer() {{
  if (pc) pc.close();
  pc = new RTCPeerConnection({{ iceServers: ICE }});

  pc.onicecandidate = (ev) => {{
    if (ev.candidate && ws && ws.readyState === WebSocket.OPEN) {{
      ws.send(JSON.stringify({{ type: 'candidate', candidate: ev.candidate }}));
    }}
  }};

  pc.onconnectionstatechange = () => {{
    const s = pc.connectionState;
    setStatus('חיבור: ' + s, s === 'connected' ? 'ok' : s === 'failed' ? 'err' : 'muted');
  }};

  localStream.getTracks().forEach(t => pc.addTrack(t, localStream));
}}

async function sendOffer() {{
  makePeer();
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  ws.send(JSON.stringify({{ type: 'offer', sdp: pc.localDescription }}));
  setStatus('נשלח offer, ממתין', 'muted');
}}

async function start() {{
  startBtn.disabled = true;
  setStatus('מבקש הרשאות', 'muted');

  try {{
    localStream = await navigator.mediaDevices.getUserMedia({{ video: true, audio: true }});
    localVideo.srcObject = localStream;
  }} catch (e) {{
    setStatus('אין הרשאות מצלמה/מיקרופון', 'err');
    startBtn.disabled = false;
    return;
  }}

  ws = new WebSocket(wsUrl());

  ws.onopen = () => setStatus('מחובר לשרת, ממתין לצופה', 'muted');
  ws.onclose = () => setStatus('התנתק מהשרת', 'err');
  ws.onerror = () => setStatus('שגיאת WS', 'err');

  ws.onmessage = async (msg) => {{
    const data = JSON.parse(msg.data);

    if (data.type === 'viewer-joined') {{
      setStatus('צופה הצטרף, יוצר חיבור', 'muted');
      await sendOffer();
    }}

    if (data.type === 'answer') {{
      await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      setStatus('משדר', 'ok');
    }}

    if (data.type === 'candidate' && pc) {{
      try {{ await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); }} catch (e) {{}}
    }}
  }};
}}
</script>
"""
    return page_shell(f"{APP_TITLE} Host", body)


@app.get("/view/{room_id}", response_class=HTMLResponse)
def viewer_page(room_id: str, request: Request, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Unauthorized", status_code=401)

    ice_servers = get_ice_servers_js()

    body = f"""
<div class="card">
  <p class="muted">ממתין לשידור. ודא שבמחשב לחצת Start.</p>
  <div class="row">
    <span class="muted">Room: <code>{room_id}</code></span>
    <span id="status" class="muted">מתחבר</span>
  </div>
</div>
<br/>
<video id="remoteVideo" autoplay playsinline controls style="width:100%;max-width:100vw;"></video>

<script>
const ROOM_ID  = {room_id!r};
const TOKEN    = {token!r};
const ICE      = {ice_servers};

const statusEl = document.getElementById('status');
const remoteVideo = document.getElementById('remoteVideo');

let ws, pc;

function setStatus(t, cls) {{
  statusEl.textContent = t;
  statusEl.className = cls || 'muted';
}}

function wsUrl() {{
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  return `${{proto}}://${{location.host}}/ws/${{ROOM_ID}}?token=${{TOKEN}}`;
}}

function makePeer() {{
  if (pc) pc.close();
  pc = new RTCPeerConnection({{ iceServers: ICE }});

  pc.ontrack = (ev) => {{
    if (remoteVideo.srcObject !== ev.streams[0]) {{
      remoteVideo.srcObject = ev.streams[0];
      remoteVideo.play().catch(() => setStatus('לחץ Play לצפייה', 'warn'));
    }}
  }};

  pc.onicecandidate = (ev) => {{
    if (ev.candidate && ws && ws.readyState === WebSocket.OPEN) {{
      ws.send(JSON.stringify({{ type: 'candidate', candidate: ev.candidate }}));
    }}
  }};

  pc.onconnectionstatechange = () => {{
    const s = pc.connectionState;
    setStatus('חיבור: ' + s, s === 'connected' ? 'ok' : s === 'failed' ? 'err' : 'muted');
  }};
}}

function init() {{
  ws = new WebSocket(wsUrl());

  ws.onopen = () => {{
    setStatus('מחובר, מחכה לשידור', 'muted');
    ws.send(JSON.stringify({{ type: 'viewer-joined' }}));
  }};

  ws.onclose = () => {{
    setStatus('נותק, מנסה שוב', 'err');
    setTimeout(init, 2000);
  }};

  ws.onmessage = async (msg) => {{
    const data = JSON.parse(msg.data);

    if (data.type === 'offer') {{
      makePeer();
      await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      ws.send(JSON.stringify({{ type: 'answer', sdp: pc.localDescription }}));
      setStatus('נשלח answer', 'muted');
    }}

    if (data.type === 'candidate' && pc) {{
      try {{ await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); }} catch (e) {{}}
    }}
  }};
}}

init();
</script>
"""
    return page_shell(f"{APP_TITLE} View", body)


@app.websocket("/ws/{room_id}")
async def ws_room(websocket: WebSocket, room_id: str, token: str = Query(...)):
    if not validate_token(room_id, token):
        await websocket.close(code=1008)
        return

    await websocket.accept()
    rooms.setdefault(room_id, set()).add(websocket)

    try:
        while True:
            data = await websocket.receive_text()
            dead = set()
            for ws in list(rooms.get(room_id, [])):
                if ws is not websocket:
                    try:
                        await ws.send_text(data)
                    except Exception:
                        dead.add(ws)
            for ws in dead:
                rooms[room_id].discard(ws)
    except WebSocketDisconnect:
        pass
    finally:
        rooms.get(room_id, set()).discard(websocket)
        if room_id in rooms and not rooms[room_id]:
            rooms.pop(room_id, None)
