"""home-e connector for Home Assistant.

Keeps an OUTBOUND, encrypted realtime connection from this Home Assistant to
the home-e app, receives commands on it, runs Home Assistant Core calls with a separately verified administrator token,
keeps the Supervisor token for Supervisor operations, and posts each result back. Nothing is opened on the router.

Pairing: while unpaired, the add-on announces itself to home-e with a random
install id and a 6-digit code. The owner confirms it in the home-e app (found
automatically on the same internet connection, or by typing the code shown
here). The add-on then receives its private connector token.
"""

import asyncio
import json
import hashlib
import hmac
import logging
import os
import secrets
import time
from urllib.parse import quote

import aiohttp
from aiohttp import web

VERSION = "1.0.9"
DATA_DIR = os.environ.get("HOME_E_DATA", "/data")
OPTIONS_FILE = f"{DATA_DIR}/options.json"
STATE_FILE = f"{DATA_DIR}/home_e.json"
SUPERVISOR = os.environ.get("HOME_E_SUPERVISOR", "http://supervisor").rstrip("/")
# Long-Lived Access Tokens authenticate against Home Assistant Core itself.
# The Supervisor API proxy is separate and is reserved for Supervisor calls.
CORE = os.environ.get("HOMEASSISTANT_URL", "http://homeassistant:8123").rstrip("/")
CORE_WS = CORE.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/api/websocket"
def _supervisor_token():
    # s6-overlay v3 starts CMD with a clean environment: the Supervisor token
    # lives in the container environment folder instead.
    token = os.environ.get("SUPERVISOR_TOKEN") or os.environ.get("HASSIO_TOKEN")
    if token:
        return token
    for path in ("/run/s6/container_environment/SUPERVISOR_TOKEN", "/var/run/s6/container_environment/SUPERVISOR_TOKEN"):
        try:
            with open(path, encoding="utf-8") as f:
                value = f.read().strip()
            if value:
                return value
        except OSError:
            pass
    return ""


TOKEN = _supervisor_token()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [home-e] %(message)s")
log = logging.getLogger("home-e")

alive = {"at": time.time()}  # last sign of life from home-e (session or realtime traffic)
status = {"state": "starting", "code": None, "location": None, "detail": "", "since": time.time()}


def set_status(state, detail=""):
    if status["state"] != state or status["detail"] != detail:
        status.update(state=state, detail=detail, since=time.time())
        log.info("Κατάσταση: %s %s", state, detail)


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)


def server_base():
    server = load_json(OPTIONS_FILE, {}).get("server") or "https://home-e.floot.app"
    return server.rstrip("/") + "/_api"


def auth_headers(token=None):
    return {"Authorization": f"Bearer {token or TOKEN}", "Content-Type": "application/json"}


async def ha_info(session, state=None):
    core_token = (state or {}).get("core_token") or TOKEN
    try:
        async with session.get(f"{CORE}/api/config", headers=auth_headers(core_token), timeout=aiohttp.ClientTimeout(total=15)) as r:
            if r.status == 200:
                cfg = await r.json()
                status["location"] = cfg.get("location_name")
                return {"haVersion": str(cfg.get("version", ""))[:40], "locationName": str(cfg.get("location_name", ""))[:120]}
    except Exception as e:  # Home Assistant may still be starting
        log.debug("ha_info: %s", e)
    return {}


# ---------------------------------------------------------------- commands

async def http_call(session, base, payload, token=None):
    method = str(payload.get("method", "GET")).upper()
    path = str(payload.get("path", ""))
    if not path.startswith("/"):
        raise ValueError("bad path")
    body = payload.get("body")
    async with session.request(
        method,
        base + path,
        headers=auth_headers(token),
        data=None if body is None else json.dumps(body),
        timeout=aiohttp.ClientTimeout(total=110),
    ) as r:
        return {"status": r.status, "body": await r.text()}


async def ws_call(session, message, token=None):
    async with session.ws_connect(CORE_WS, max_msg_size=64 * 1024 * 1024) as ws:
        first = await ws.receive_json(timeout=15)
        if first.get("type") == "auth_required":
            await ws.send_json({"type": "auth", "access_token": token or TOKEN})
            ok = await ws.receive_json(timeout=15)
            if ok.get("type") != "auth_ok":
                detail = str(ok.get("message") or ok.get("code") or ok.get("type") or "Άγνωστη απάντηση")
                raise PermissionError("Το Home Assistant απέρριψε την αυθεντικοποίηση WebSocket: " + detail)
        elif first.get("type") == "auth_invalid":
            detail = str(first.get("message") or first.get("code") or "Το Home Assistant απέρριψε το token.")
            raise PermissionError("Το Home Assistant απέρριψε την αυθεντικοποίηση WebSocket: " + detail)
        await ws.send_json({**message, "id": 1})
        deadline = time.time() + 100
        while time.time() < deadline:
            msg = await ws.receive_json(timeout=max(1, deadline - time.time()))
            if msg.get("id") == 1 and msg.get("type") == "result":
                return {"success": bool(msg.get("success")), "result": msg.get("result"), "error": msg.get("error")}
        raise TimeoutError("Home Assistant did not answer")


def _is_private_host(host):
    import ipaddress
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return host.endswith(".local")


async def lan_call(session, payload):
    """GET a device on the home network (e.g. a Shelly's local RPC API).
    Only private addresses: the app can read local devices, nothing else."""
    from urllib.parse import urlparse
    url = str(payload.get("url", ""))
    u = urlparse(url)
    if u.scheme != "http" or not u.hostname or not _is_private_host(u.hostname):
        raise ValueError("only http:// on the home network")
    async with session.get(url, timeout=aiohttp.ClientTimeout(total=6)) as r:
        return {"status": r.status, "body": (await r.text())[:200000]}


seen_commands = {}


async def run_command(session, conn, cmd):
    cid = cmd.get("id")
    if not cid:
        return
    now = time.time()
    for k in [k for k, t in seen_commands.items() if now - t > 600]:
        seen_commands.pop(k, None)
    if cid in seen_commands:
        return
    seen_commands[cid] = now
    kind = cmd.get("kind")
    payload = cmd.get("payload") or {}
    out = {"id": cid}
    try:
        if kind == "rest":
            out.update(ok=True, result=await http_call(session, CORE, payload, conn.get("core_token") or TOKEN))
        elif kind == "supervisor":
            out.update(ok=True, result=await http_call(session, SUPERVISOR, payload, TOKEN))
        elif kind == "lan":
            out.update(ok=True, result=await lan_call(session, payload))
        elif kind == "ws":
            out.update(ok=True, result=await ws_call(session, payload.get("message") or {}, conn.get("core_token") or TOKEN))
        elif kind == "ha_auth":
            candidate = str(payload.get("token") or "").strip()
            if len(candidate) < 40:
                raise ValueError("Το Home Assistant access token είναι κενό ή πολύ μικρό. Επικόλλησε ολόκληρο το Long-Lived Access Token.")
            # Verify byte-for-byte integrity across the app → queue → add-on path.
            expected_fingerprint = str(payload.get("tokenFingerprint") or "").lower()
            actual_fingerprint = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
            if not expected_fingerprint or not hmac.compare_digest(actual_fingerprint, expected_fingerprint):
                raise ValueError("Το token αλλοιώθηκε ή περικόπηκε κατά τη μεταφορά προς το Home Assistant Green. Η επαλήθευση ακεραιότητας απέτυχε πριν σταλεί στο Home Assistant. Κάνε ξανά επικόλληση απευθείας από το κουμπί «Αντιγραφή» και δοκίμασε.")
            # Test REST first. This distinguishes an invalid token from a WebSocket/proxy issue.
            probe = await http_call(session, CORE, {"method": "GET", "path": "/api/config"}, candidate)
            probe_status = int(probe.get("status", 0))
            if probe_status == 401:
                raise PermissionError("Το Home Assistant REST API απέρριψε το token (HTTP 401 Unauthorized). Το token δεν είναι ενεργό για αυτό το Home Assistant ή έχει ανακληθεί. Δεν πρόκειται για δικαιώματα Administrator.")
            if probe_status == 403:
                raise PermissionError("Το Home Assistant REST API αναγνώρισε το token αλλά απαγόρευσε την πρόσβαση (HTTP 403 Forbidden). Έλεγξε τον λογαριασμό και τα δικαιώματά του.")
            if probe_status != 200:
                raise RuntimeError("Ο προέλεγχος REST του Home Assistant απέτυχε με HTTP " + str(probe_status) + ". Απόκριση: " + str(probe.get("body") or "")[:500])
            try:
                identity = await ws_call(session, {"type": "auth/current_user"}, candidate)
            except PermissionError as ws_error:
                raise PermissionError("Το token πέρασε επιτυχώς τον έλεγχο REST API (/api/config), αλλά απορρίφθηκε στο WebSocket (/api/websocket). Αυτό δείχνει ασυμφωνία στη διαδρομή WebSocket του Supervisor ή στο endpoint, όχι λάθος αντιγραφή token. Τεχνική λεπτομέρεια: " + str(ws_error))
            identity_data = identity.get("result") if isinstance(identity, dict) else None
            if not identity.get("success"):
                detail = identity.get("error") or {}
                reason = (detail.get("message") or detail.get("code")) if isinstance(detail, dict) else str(detail)
                raise PermissionError("Το WebSocket δέχτηκε τη σύνδεση αλλά απέτυχε το auth/current_user: " + str(reason or "χωρίς επιπλέον λεπτομέρεια"))
            if not isinstance(identity_data, dict):
                raise RuntimeError("Το Home Assistant απάντησε χωρίς στοιχεία χρήστη στο auth/current_user.")
            if identity_data.get("is_admin") is not True:
                username = str(identity_data.get("name") or "ο συγκεκριμένος χρήστης")
                raise PermissionError("Το token είναι έγκυρο, αλλά ο χρήστης «" + username + "» δεν έχει δικαιώματα διαχειριστή. Χρειάζεται token από λογαριασμό Administrator.")
            conn["core_token"] = candidate
            save_state(conn)
            out.update(ok=True, result={"isAdmin": True, "name": str(identity_data.get("name") or "")[:120]})
        else:
            out.update(ok=False, error=f"Άγνωστη εντολή: {kind}")
    except Exception as e:
        # Diagnostics identify the failing subsystem and next check; never log credentials.
        raw = str(e)
        if payload.get("token"):
            raw = raw.replace(str(payload.get("token")), "[κρυφό token]")
        if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
            detail = "Έληξε ο χρόνος αναμονής. Έλεγξε ότι το Home Assistant Green είναι ενεργό και ότι το πρόσθετο έχει πρόσβαση στο Core."
        elif isinstance(e, aiohttp.ClientConnectorError):
            detail = "Αδυναμία σύνδεσης στο υποσύστημα " + str(kind) + ": " + raw + ". Έλεγξε δίκτυο, DNS και διαθεσιμότητα Home Assistant."
        elif isinstance(e, aiohttp.ClientResponseError):
            detail = "HTTP " + str(e.status) + " από " + str(kind) + ": " + str(e.message) + ". Έλεγξε δικαιώματα και διαθεσιμότητα υπηρεσίας."
        elif isinstance(e, PermissionError) or "auth" in raw.lower() or "token" in raw.lower():
            if "invalid access" in raw.lower():
                detail = "Το Home Assistant δεν αναγνώρισε το Long-Lived Access Token. Το token είναι πιθανότατα λανθασμένο, ανακλημένο ή δημιουργήθηκε σε διαφορετικό Home Assistant. Δημιούργησε νέο από το Προφίλ Home Assistant → Ασφάλεια → Long-Lived Access Tokens, αντέγραψέ το ολόκληρο χωρίς εισαγωγικά και δοκίμασε ξανά. Μην κοινοποιήσεις το token."
            else:
                detail = "Αποτυχία ελέγχου πρόσβασης (" + str(kind) + "): " + raw + ". Έλεγξε token, λογαριασμό και δικαιώματα."
        elif isinstance(e, ValueError):
            detail = "Μη έγκυρα δεδομένα εντολής (" + str(kind) + "): " + raw + ". Έλεγξε τις παραμέτρους."
        else:
            detail = "Αποτυχία στο υποσύστημα " + str(kind) + ": " + type(e).__name__ + ": " + raw + ". Έλεγξε την κατάσταση του Home Assistant και τα αρχεία καταγραφής του πρόσθετου."
        log.warning("Εντολή %s απέτυχε (%s): %s", kind, type(e).__name__, detail[:1000])
        out.update(ok=False, error=detail[:3900])
    for attempt in range(4):
        try:
            async with session.post(
                f"{server_base()}/connector/result",
                headers={"Authorization": f"Bearer {conn['token']}", "Content-Type": "application/json"},
                data=json.dumps(out),
                timeout=aiohttp.ClientTimeout(total=30),
            ) as r:
                if r.status < 500:
                    return
        except Exception as e:
            log.warning("Αποστολή αποτελέσματος απέτυχε: %s", e)
        await asyncio.sleep(1 + attempt * 2)


# ---------------------------------------------------------------- pairing

async def pair(session, state):
    if not state.get("install_id"):
        state["install_id"] = secrets.token_urlsafe(32)
    if not state.get("pairing_code"):
        state["pairing_code"] = f"{secrets.randbelow(900000) + 100000}"
    save_state(state)
    status["code"] = state["pairing_code"]
    log.info("==============================================")
    log.info(" Άνοιξε την εφαρμογή home-e → Σύνδεση.")
    log.info(" Κωδικός σύνδεσης: %s", state["pairing_code"])
    log.info("==============================================")
    set_status("waiting", "Περιμένει επιβεβαίωση από την εφαρμογή home-e")
    started = time.time()
    while True:
        try:
            body = {"installId": state["install_id"], "pairingCode": state["pairing_code"], "addonVersion": VERSION}
            body.update(await ha_info(session, state))
            async with session.post(
                f"{server_base()}/connector/hello",
                json=body,
                timeout=aiohttp.ClientTimeout(total=20),
            ) as r:
                data = await r.json(content_type=None)
            if data.get("status") == "paired" and data.get("token"):
                state["token"] = data["token"]
                state["connector_id"] = data.get("connectorId")
                state.pop("pairing_code", None)
                save_state(state)
                status["code"] = None
                log.info("Συνδέθηκε με την εφαρμογή home-e.")
                return
        except Exception as e:
            set_status("waiting", f"Δεν απαντά η εφαρμογή home-e ({type(e).__name__}), ξαναδοκιμάζει…")
        await asyncio.sleep(3 if time.time() - started < 1800 else 20)


# ---------------------------------------------------------------- realtime

async def connected_loop(session, state):
    """Returns when the pairing was revoked."""
    backoff = 1
    while True:
        try:
            body = {"addonVersion": VERSION}
            body.update(await ha_info(session, state))
            async with session.post(
                f"{server_base()}/connector/session",
                headers={"Authorization": f"Bearer {state['token']}", "Content-Type": "application/json"},
                data=json.dumps(body),
                timeout=aiohttp.ClientTimeout(total=20),
            ) as r:
                if r.status == 401:
                    log.warning("Η σύνδεση ακυρώθηκε από την εφαρμογή home-e. Νέα σύζευξη…")
                    for k in ("token", "connector_id"):
                        state.pop(k, None)
                    save_state(state)
                    return
                if r.status != 200:
                    response_text = (await r.text())[:500]
                    raise RuntimeError("Η εφαρμογή home-e απάντησε με HTTP " + str(r.status) + " κατά την ανανέωση συνεδρίας. Απόκριση: " + response_text)
                sess = await r.json(content_type=None)
            alive["at"] = time.time()

            for cmd in sess.get("pending", []):
                asyncio.create_task(run_command(session, state, cmd))

            endpoint = sess["wssEndpoint"]
            url = endpoint + ("&" if "?" in endpoint else "?") + "token=" + quote(sess["realtimeToken"])
            async with session.ws_connect(url, autoping=True, max_msg_size=16 * 1024 * 1024) as ws:
                await ws.send_json({"action": "subscribe", "channel": sess["channel"]})
                await ws.send_json({"action": "subscribe", "channel": sess["presenceChannel"]})
                await ws.send_json({"action": "ping", "id": 0})
                set_status("connected", "Συνδεδεμένο με την εφαρμογή home-e")
                backoff = 1
                renew_at = time.time() + 50 * 60
                last_rx = time.time()
                ping_id = 0
                while time.time() < renew_at:
                    try:
                        msg = await ws.receive(timeout=50)
                    except asyncio.TimeoutError:
                        if time.time() - last_rx > 130:
                            raise RuntimeError("η σύνδεση σταμάτησε να απαντά")
                        ping_id += 1
                        await ws.send_json({"action": "ping", "id": ping_id})
                        continue
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        last_rx = time.time()
                        alive["at"] = last_rx
                        try:
                            data = json.loads(msg.data)
                        except ValueError:
                            continue
                        if data.get("channel") == sess["channel"]:
                            payload = data.get("data") or {}
                            if payload.get("type") == "cmd":
                                asyncio.create_task(run_command(session, state, payload))
                    elif msg.type in (aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.ERROR):
                        raise RuntimeError("η σύνδεση έκλεισε")
        except aiohttp.ClientConnectorError as e:
            reason = "Δεν μπορεί να συνδεθεί με τον διακομιστή home-e: " + str(e) + ". Έλεγξε σύνδεση Internet, DNS και αν είναι προσβάσιμο το home-e.floot.app."
            set_status("reconnecting", reason + " Νέα προσπάθεια σε " + str(backoff) + "s.")
            log.warning(reason)
            await asyncio.sleep(backoff)
        except asyncio.TimeoutError:
            reason = "Έληξε ο χρόνος αναμονής από τον διακομιστή home-e. Ελέγχεται ξανά η σύνδεση."
            set_status("reconnecting", reason + " Νέα προσπάθεια σε " + str(backoff) + "s.")
            log.warning(reason)
            await asyncio.sleep(backoff)
        except aiohttp.WSServerHandshakeError as e:
            reason = "Απέτυχε η χειραψία WebSocket με το realtime: HTTP " + str(e.status) + ". Πιθανό πρόβλημα συνεδρίας ή υπηρεσίας realtime."
            set_status("reconnecting", reason + " Νέα προσπάθεια σε " + str(backoff) + "s.")
            log.warning(reason)
            await asyncio.sleep(backoff)
        except Exception as e:
            reason = "Σφάλμα σύνδεσης (" + type(e).__name__ + "): " + str(e) + ". Το πρόσθετο θα επανασυνδεθεί αυτόματα."
            set_status("reconnecting", reason + " Νέα προσπάθεια σε " + str(backoff) + "s.")
            log.exception("Αναλυτικό σφάλμα σύνδεσης home-e")
            await asyncio.sleep(backoff)
            backoff = min(60, backoff * 2)


async def self_update(session, force=False):
    """Ask the Supervisor to refresh the add-on store and, when a newer
    home-e is published, update this add-on. The Supervisor restarts it."""
    try:
        await http_call(session, SUPERVISOR, {"method": "POST", "path": "/store/reload"})
        info = await http_call(session, SUPERVISOR, {"method": "GET", "path": "/addons/self/info"})
        data = json.loads(info["body"]).get("data", {})
        slug = data.get("slug")
        latest = data.get("version_latest")
        if slug and (force or data.get("update_available")) and latest and latest != VERSION:
            log.info("Νέα έκδοση %s διαθέσιμη, ενημέρωση…", latest)
            await http_call(session, SUPERVISOR, {"method": "POST", "path": f"/store/addons/{slug}/update"})
    except Exception as e:
        log.warning("Έλεγχος ενημέρωσης απέτυχε: %s", e)


async def update_loop(session):
    await asyncio.sleep(60)
    while True:
        await self_update(session)
        await asyncio.sleep(6 * 3600)


async def liveness_watchdog():
    """If nothing has been heard from home-e for 10 minutes while paired,
    something is stuck: exit, and the Supervisor's watchdog restarts us."""
    while True:
        await asyncio.sleep(60)
        if status["state"] in ("connected", "reconnecting") and time.time() - alive["at"] > 600:
            log.error("Καμία επικοινωνία με το home-e για 10 λεπτά: επανεκκίνηση του πρόσθετου.")
            os._exit(1)


async def main_loop():
    if not TOKEN:
        set_status("error", "Λείπει το SUPERVISOR_TOKEN")
        raise SystemExit(1)
    async with aiohttp.ClientSession() as session:
        asyncio.create_task(update_loop(session))
        asyncio.create_task(liveness_watchdog())
        while True:
            state = load_json(STATE_FILE, {})
            if not state.get("token"):
                await pair(session, state)
            else:
                await connected_loop(session, state)


# ---------------------------------------------------------------- ingress page

PAGE = """<!doctype html><html lang="el"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="5">
<title>home-e</title><style>
body{font-family:system-ui,sans-serif;background:#f6f3ee;color:#24303a;margin:0;padding:32px;text-align:center}
.card{max-width:420px;margin:0 auto;background:#fff;border-radius:16px;padding:28px;box-shadow:0 2px 12px #0001}
h1{font-size:22px;margin:0 0 8px}.code{font:700 44px ui-monospace,monospace;letter-spacing:6px;color:#c8761e;margin:18px 0}
.ok{color:#2f7d4f;font-weight:600}p{line-height:1.5}</style></head><body><div class="card">
<h1>home-e</h1>{body}</div></body></html>"""


async def page(request):
    if status["state"] == "connected":
        body = f'<p class="ok">✓ Συνδεδεμένο</p><p>{status.get("location") or "Home Assistant"} ελέγχεται από την εφαρμογή home-e.</p>'
    elif status.get("code"):
        body = (
            "<p>Άνοιξε την εφαρμογή <b>home-e</b> → <b>Σύνδεση</b> και πάτα <b>Σύνδεση</b>.</p>"
            "<p>Αν δεν το βρει μόνη της, γράψε αυτόν τον κωδικό:</p>"
            f'<div class="code">{status["code"]}</div>'
        )
    else:
        body = f"<p>{status.get('detail') or 'Ξεκινάει…'}</p>"
    return web.Response(text=PAGE.replace("{body}", body), content_type="text/html")


async def main():
    app = web.Application()
    app.router.add_get("/", page)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "0.0.0.0", 8099).start()
    log.info("home-e %s ξεκίνησε.", VERSION)
    await main_loop()


if __name__ == "__main__":
    asyncio.run(main())
