import os
import secrets
import io
from typing import Dict, Set
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware

APP_TITLE = "Baby Monitor"
app = FastAPI(title=APP_TITLE)

# room_id -> set of websockets
rooms: Dict[str, Set[WebSocket]] = {}

# In-memory token store: room_id -> token
room_tokens: Dict[str, str] = {}

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static only if directory exists
if os.path.isdir("./static"):
    app.mount("/static", StaticFiles(directory="./static"), name="static")


# ---------------------------------------------------------------------------
# ICE / TURN configuration
#
# Option A (recommended for production): set env vars and use your own TURN.
# Option B (zero-config, good enough for personal use): use the free public
#   TURN servers from Open Relay (https://www.metered.ca/tools/openrelay/).
#   They rotate credentials; the ones below are long-lived demo credentials.
# ---------------------------------------------------------------------------
def get_ice_servers_js() -> str:
    """
    Returns a JS array literal of RTCIceServer objects.

    Priority:
      1. If TURN_HOST env var is set → use your private TURN server.
      2. Else → use Open Relay free public TURN (works cross-network, no sign-up).
    """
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
    else:
        # Open Relay Project – free public TURN – https://www.metered.ca/tools/openrelay/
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
    input {{ padding: 10px 12px; border-radius: 10px; border: 1px solid rgba(255,255,255,0.18); background: rgba(0,0,0,0.2); color:#e6eefc; }}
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


def generate_token() -> str:
    return secrets.token_urlsafe(16)


def validate_token(room_id: str, token: str) -> bool:
    stored = room_tokens.get(room_id)
    if not stored:
        return False
    # Constant-time compare to prevent timing attacks
    return secrets.compare_digest(stored, token)


def base_url(request: Request) -> str:
    """Reconstruct the public base URL, respecting reverse-proxy headers."""
    forwarded_proto = request.headers.get("x-forwarded-proto")
    scheme = forwarded_proto or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{scheme}://{host}"


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    room = secrets.token_urlsafe(6)
    token = generate_token()
    room_tokens[room] = token
    return RedirectResponse(url=f"/room/{room}?token={token}")


@app.get("/room/{room_id}", response_class=HTMLResponse)
def room_landing(room_id: str, request: Request, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Invalid room ID or token", status_code=403)

    base = base_url(request)
    host_url  = f"{base}/host/{room_id}?token={token}"
    view_url  = f"{base}/view/{room_id}?token={token}"
    qr_url    = f"{base}/qr/{room_id}?token={token}"

    body = f"""
<div class="card">
  <p class="muted">
    החיבור עובד גם בין רשתות שונות (אינטרנט). ההזרמה תתחיל אחרי שתלחץ Start במחשב ותאשר הרשאות מצלמה ומיקרופון.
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
      <p><a href="{view_url}"><code>{view_url}</code></a></p>
      <img alt="QR לנייד" src="{qr_url}" />
    </div>
  </div>
  <p class="warn">
    ⚠️ שמור את הקישור בסוד — כל מי שיש לו אותו יכול לצפות בשידור.
  </p>
</div>
"""
    return page_shell(f"{APP_TITLE} – חיבור", body)


@app.get("/host/{room_id}", response_class=HTMLResponse)
def host_page(room_id: str, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Unauthorized", status_code=401)

    ice_servers = get_ice_servers_js()

    body = f"""
<div class="card">
  <p class="muted">
    לחץ Start, אשר הרשאות מצלמה ומיקרופון, ואז פתח את עמוד הצופה בנייד.
  </p>
  <div class="row">
    <button id="startBtn" onclick="start()">▶ Start</button>
    <span class="muted">Room: <code>{room_id}</code></span>
    <span id="status" class="muted">ממתין...</span>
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
  if (pc) {{ pc.close(); }}
  pc = new RTCPeerConnection({{ iceServers: ICE }});

  pc.onicecandidate = (ev) => {{
    if (ev.candidate && ws.readyState === WebSocket.OPEN) {{
      ws.send(JSON.stringify({{ type: 'candidate', candidate: ev.candidate }}));
    }}
  }};

  pc.onconnectionstatechange = () => {{
    const s = pc.connectionState;
    setStatus('חיבור: ' + s, s === 'connected' ? 'ok' : s === 'failed' ? 'err' : 'muted');
    if (s === 'failed') {{
      setStatus('חיבור נכשל – מנסה מחדש...', 'err');
      setTimeout(sendOffer, 2000);
    }}
  }};

  pc.oniceconnectionstatechange = () => {{
    if (pc.iceConnectionState === 'disconnected') {{
      setStatus('הצופה התנתק', 'warn');
    }}
  }};

  localStream.getTracks().forEach(t => pc.addTrack(t, localStream));
}}

async function sendOffer() {{
  makePeer();
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  ws.send(JSON.stringify({{ type: 'offer', sdp: pc.localDescription }}));
  setStatus('Offer נשלח, ממתין לתשובה...', 'muted');
}}

async function start() {{
  startBtn.disabled = true;
  setStatus('מבקש הרשאות...', 'muted');

  try {{
    localStream = await navigator.mediaDevices.getUserMedia({{ video: true, audio: true }});
    localVideo.srcObject = localStream;
  }} catch (e) {{
    setStatus('נדחו הרשאות מצלמה/מיקרופון!', 'err');
    startBtn.disabled = false;
    console.error(e);
    return;
  }}

  ws = new WebSocket(wsUrl());

  ws.onopen = () => setStatus('מחובר לשרת סיגנלינג. ממתין לצופה...', 'muted');
  ws.onclose = () => setStatus('התנתק מהשרת', 'err');
  ws.onerror = (e) => {{ setStatus('שגיאת WebSocket', 'err'); console.error(e); }};

  ws.onmessage = async (msg) => {{
    const data = JSON.parse(msg.data);

    if (data.type === 'viewer-joined') {{
      setStatus('צופה הצטרף – יוצר חיבור...', 'muted');
      await sendOffer();
    }}

    if (data.type === 'answer') {{
      await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      setStatus('מחובר ומשדר!', 'ok');
    }}

    if (data.type === 'candidate' && pc) {{
      try {{ await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); }}
      catch (e) {{ console.warn('ICE candidate error:', e); }}
    }}
  }};
}}
</script>
"""
    return page_shell(f"{APP_TITLE} – Host (מחשב)", body)


@app.get("/view/{room_id}", response_class=HTMLResponse)
def viewer_page(room_id: str, token: str = Query(...)):
    if not validate_token(room_id, token):
        return HTMLResponse(content="Unauthorized", status_code=401)

    ice_servers = get_ice_servers_js()

    body = f"""
<div class="card">
  <p class="muted">
    ממתין לשידור מהמחשב... ודא שה-Host לחץ Start.
  </p>
  <div class="row">
    <span class="muted">Room: <code>{room_id}</code></span>
    <span id="status" class="muted">מתחבר...</span>
  </div>
</div>
<br/>
<video id="remoteVideo" autoplay playsinline controls style="width:100%;max-width:100vw;"></video>

<script>
const ROOM_ID  = {room_id!r};
const TOKEN    = {token!r};
const ICE      = {ice_servers};

const statusEl   = document.getElementById('status');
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
  if (pc) {{ pc.close(); }}
  pc = new RTCPeerConnection({{ iceServers: ICE }});

  pc.ontrack = (ev) => {{
    if (remoteVideo.srcObject !== ev.streams[0]) {{
      remoteVideo.srcObject = ev.streams[0];
      // Mobile browsers often need a user gesture; try to autoplay anyway
      remoteVideo.play().catch(() => setStatus('לחץ Play לצפייה', 'warn'));
    }}
  }};

  pc.onicecandidate = (ev) => {{
    if (ev.candidate && ws.readyState === WebSocket.OPEN) {{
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
    setStatus('מחובר – מחכה לשידור...', 'muted');
    ws.send(JSON.stringify({{ type: 'viewer-joined' }}));
  }};

  ws.onclose = () => {{
    setStatus('התנתק מהשרת – מנסה שוב בעוד 3 שניות...', 'err');
    setTimeout(init, 3000);
  }};

  ws.onerror = (e) => {{ console.error('WS error', e); }};

  ws.onmessage = async (msg) => {{
    const data = JSON.parse(msg.data);

    if (data.type === 'offer') {{
      makePeer();
      await pc.setRemoteDescription(new RTCSessionDescription(data.sdp));
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      ws.send(JSON.stringify({{ type: 'answer', sdp: pc.localDescription }}));
      setStatus('Answer נשלח – מתחבר...', 'muted');
    }}

    if (data.type === 'candidate' && pc) {{
      try {{ await pc.addIceCandidate(new RTCIceCandidate(data.candidate)); }}
      catch (e) {{ console.warn('ICE candidate error:', e); }}
    }}
  }};
}}

init();
</script>
"""
    return page_shell(f"{APP_TITLE} – View (נייד)", body)


@app.get("/qr/{room_id}")
def qr_png(room_id: str, request: Request, token: str = Query(...)):
    """מייצר QR code עם ה-URL המלא (כולל host) לצפייה מהנייד."""
    if not validate_token(room_id, token):
        return HTMLResponse(content="Unauthorized", status_code=401)

    try:
        import qrcode
    except ImportError:
        return HTMLResponse(content="qrcode package not installed (pip install qrcode[pil])", status_code=500)

    base = base_url(request)
    full_url = f"{base}/view/{room_id}?token={token}"

    img = qrcode.make(full_url)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)
    return Response(content=buf.getvalue(), media_type="image/png")


# ---------------------------------------------------------------------------
# WebSocket signaling hub
# ---------------------------------------------------------------------------

@app.websocket("/ws/{room_id}")
async def ws_room(websocket: WebSocket, room_id: str, token: str = Query(...)):
    if not validate_token(room_id, token):
        await websocket.close(code=1008)
        return

    await websocket.accept()

    if room_id not in rooms:
        rooms[room_id] = set()
    rooms[room_id].add(websocket)

    try:
        while True:
            data = await websocket.receive_text()
            # Broadcast to every other peer in the same room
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
