import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

app = FastAPI()

BASE_DIR = Path(__file__).resolve().parent
_env_db = os.getenv("DB_PATH")
DB_PATH = str(Path(_env_db)) if _env_db else str(BASE_DIR / "activations.db")
BACKUP_PATH = Path(DB_PATH).with_suffix(".backup.json")

ADMIN_USER = os.getenv("ADMIN_USER", "LaskarXMike")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "LaskarXMike120")
SESSION_SECRET = os.getenv("SESSION_SECRET", "laskarxmike-violet-secret-key")


def sign_session(username: str) -> str:
    sig = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{username}.{sig}"


def verify_session_cookie(cookie_val: Optional[str]) -> bool:
    if not cookie_val or "." not in cookie_val:
        return False
    username, sig = cookie_val.split(".", 1)
    expected = hmac.new(
        SESSION_SECRET.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(username, ADMIN_USER) and hmac.compare_digest(sig, expected)


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def sync_backup_from_db(conn: sqlite3.Connection):
    rows = conn.execute("SELECT * FROM activation_codes").fetchall()
    data = [dict(r) for r in rows]
    BACKUP_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = BACKUP_PATH.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(BACKUP_PATH)


def restore_from_backup_if_empty(conn: sqlite3.Connection):
    count = conn.execute("SELECT COUNT(*) AS cnt FROM activation_codes").fetchone()["cnt"]
    if count == 0 and BACKUP_PATH.exists():
        try:
            items = json.loads(BACKUP_PATH.read_text(encoding="utf-8"))
            for item in items:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO activation_codes
                        (code, duration_days, expires_at, max_devices, active, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["code"],
                        item["duration_days"],
                        item["expires_at"],
                        item.get("max_devices"),
                        item.get("active", 1),
                        item["created_at"],
                    ),
                )
            conn.commit()
        except Exception as e:
            print(f"[BACKUP] Restore error: {e}")


def init_db():
    db_path_obj = Path(DB_PATH).resolve()
    db_path_obj.parent.mkdir(parents=True, exist_ok=True)
    print(f"[DB] Using DB_PATH={db_path_obj}")

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS activation_codes (
            code TEXT PRIMARY KEY,
            duration_days INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            max_devices INTEGER,
            active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS activation_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL,
            device_id TEXT,
            ip_address TEXT,
            app_id TEXT,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    restore_from_backup_if_empty(conn)
    sync_backup_from_db(conn)
    conn.close()


init_db()


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _evaluate_code(cur, code_clean: str, device_id: Optional[str], ip: str, app_id: str, now: datetime):
    row = cur.execute(
        "SELECT * FROM activation_codes WHERE code = ?", (code_clean,)
    ).fetchone()

    if not row or row["active"] != 1:
        cur.execute(
            """
            INSERT INTO activation_logs (code, device_id, ip_address, app_id, status, created_at)
            VALUES (?, ?, ?, ?, 'invalid', ?)
            """,
            (code_clean, device_id, ip, app_id, now.isoformat()),
        )
        return False, 400, "Code invalide ou inactif", None, 0

    expires_dt = datetime.fromisoformat(row["expires_at"])
    if expires_dt.tzinfo is None:
        expires_dt = expires_dt.replace(tzinfo=timezone.utc)
    if now >= expires_dt:
        cur.execute(
            """
            INSERT INTO activation_logs (code, device_id, ip_address, app_id, status, created_at)
            VALUES (?, ?, ?, ?, 'expired', ?)
            """,
            (code_clean, device_id, ip, app_id, now.isoformat()),
        )
        return False, 400, "Code expiré", None, 0

    distinct_devices = [
        r["device_id"]
        for r in cur.execute(
            """
            SELECT DISTINCT device_id FROM activation_logs
            WHERE code = ? AND status = 'valid' AND device_id IS NOT NULL
            """,
            (code_clean,),
        ).fetchall()
    ]

    max_dev = row["max_devices"]
    if max_dev is not None:
        already_known = device_id in distinct_devices
        if not already_known and len(distinct_devices) >= max_dev:
            cur.execute(
                """
                INSERT INTO activation_logs (code, device_id, ip_address, app_id, status, created_at)
                VALUES (?, ?, ?, ?, 'device_limit', ?)
                """,
                (code_clean, device_id, ip, app_id, now.isoformat()),
            )
            return False, 403, f"Limite de {max_dev} appareil(s) atteinte", None, 0

    cur.execute(
        """
        INSERT INTO activation_logs (code, device_id, ip_address, app_id, status, created_at)
        VALUES (?, ?, ?, ?, 'valid', ?)
        """,
        (code_clean, device_id, ip, app_id, now.isoformat()),
    )

    used_set = set(distinct_devices)
    if device_id:
        used_set.add(device_id)

    return True, 200, "OK", row, len(used_set)


BASE_STYLES = """
<style>
    :root {
        --bg-black: #050508;
        --bg-card: #0d0b14;
        --bg-input: #141022;
        --border-violet: #4c1d95;
        --violet-main: #8b5cf6;
        --violet-bright: #a855f7;
        --violet-glow: rgba(139, 92, 246, 0.28);
        --text-main: #f5f3ff;
        --text-muted: #a78bfa;
    }
    * { box-sizing: border-box; }
    body {
        margin: 0;
        padding: 20px;
        font-family: 'Segoe UI', Arial, sans-serif;
        background: radial-gradient(circle at top, #1b0b38 0%, var(--bg-black) 55%);
        color: var(--text-main);
        min-height: 100vh;
    }
    .container {
        max-width: 960px;
        margin: 0 auto;
    }
    .login-box {
        max-width: 420px;
        margin: 60px auto;
        background: var(--bg-card);
        border: 1px solid var(--border-violet);
        box-shadow: 0 0 30px var(--violet-glow);
        border-radius: 14px;
        padding: 28px;
    }
    h1, h2 {
        margin-top: 0;
        color: var(--text-main);
        letter-spacing: 0.4px;
    }
    .subtitle {
        color: var(--text-muted);
        font-size: 13px;
        margin-bottom: 18px;
    }
    .card {
        background: var(--bg-card);
        border: 1px solid var(--border-violet);
        box-shadow: 0 0 22px rgba(124, 58, 237, 0.14);
        border-radius: 14px;
        padding: 20px;
        margin-bottom: 22px;
    }
    label {
        display: block;
        font-size: 13px;
        color: var(--text-muted);
        margin-top: 12px;
        margin-bottom: 5px;
    }
    input, select {
        width: 100%;
        padding: 11px 12px;
        border-radius: 8px;
        border: 1px solid var(--border-violet);
        background: var(--bg-input);
        color: var(--text-main);
        font-size: 14px;
        outline: none;
    }
    input:focus, select:focus {
        border-color: var(--violet-bright);
        box-shadow: 0 0 0 2px var(--violet-glow);
    }
    button.primary-btn {
        width: 100%;
        margin-top: 18px;
        padding: 12px;
        border: none;
        border-radius: 8px;
        background: linear-gradient(135deg, #7c3aed, #a855f7);
        color: #ffffff;
        font-weight: 700;
        font-size: 14px;
        cursor: pointer;
        box-shadow: 0 4px 18px var(--violet-glow);
    }
    button.primary-btn:hover {
        filter: brightness(1.08);
    }
    button.del-btn {
        padding: 6px 10px;
        border: 1px solid #ef4444;
        border-radius: 6px;
        background: rgba(153, 27, 27, 0.25);
        color: #fecaca;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
    }
    button.del-btn:hover {
        background: rgba(185, 28, 28, 0.45);
    }
    button.clean-btn {
        padding: 7px 12px;
        border: 1px solid var(--violet-main);
        border-radius: 7px;
        background: rgba(139, 92, 246, 0.18);
        color: #ede9fe;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
    }
    .card-head {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        flex-wrap: wrap;
        margin-bottom: 12px;
    }
    .card-head h2 {
        margin: 0;
    }
    .topbar {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        margin-bottom: 20px;
        flex-wrap: wrap;
    }
    .logout-link {
        color: #d8b4fe;
        text-decoration: none;
        border: 1px solid var(--border-violet);
        background: var(--bg-input);
        padding: 8px 14px;
        border-radius: 8px;
        font-size: 13px;
    }
    .error-msg {
        background: rgba(153, 27, 27, 0.25);
        border: 1px solid #ef4444;
        color: #fecaca;
        padding: 10px 12px;
        border-radius: 8px;
        font-size: 13px;
        margin-bottom: 14px;
    }
    .table-wrap {
        overflow-x: auto;
    }
    table {
        width: 100%;
        border-collapse: collapse;
        font-size: 13px;
    }
    th, td {
        padding: 10px 8px;
        border-bottom: 1px solid #24193d;
        text-align: left;
        white-space: nowrap;
    }
    th {
        color: var(--violet-bright);
        font-weight: 600;
    }
    .badge-violet {
        background: rgba(139, 92, 246, 0.2);
        border: 1px solid var(--violet-main);
        color: #ede9fe;
        padding: 2px 8px;
        border-radius: 999px;
        font-size: 12px;
    }
</style>
"""


def render_login(error: str = "") -> str:
    err_html = f'<div class="error-msg">{error}</div>' if error else ""
    return f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Connexion — LaskarXMike</title>
        {BASE_STYLES}
    </head>
    <body>
        <div class="login-box">
            <h2>Connexion Admin</h2>
            <div class="subtitle">Espace sécurisé Noir &amp; Violet</div>
            {err_html}
            <form method="post" action="/admin/login">
                <label>User</label>
                <input type="text" name="username" placeholder="User" required autocomplete="username" />

                <label>Token / Password</label>
                <input type="password" name="password" placeholder="Token / Password" required autocomplete="current-password" />

                <button class="primary-btn" type="submit">Se connecter</button>
            </form>
        </div>
    </body>
    </html>
    """


class ValidatePayload(BaseModel):
    code: str
    deviceId: Optional[str] = "unknown-device"
    appId: Optional[str] = "default"


class ClientControlPayload(BaseModel):
    mode: Optional[str] = "code"
    code: Optional[str] = ""
    device_id: Optional[str] = "unknown-device"
    platform: Optional[str] = "Android"
    model: Optional[str] = ""
    abi: Optional[str] = ""


@app.post("/api/v1/validate")
def validate_code(payload: ValidatePayload, request: Request):
    ip = get_client_ip(request)
    now = datetime.now(timezone.utc)
    code_clean = payload.code.strip()

    conn = get_db()
    cur = conn.cursor()

    ok, status_code, detail_msg, row, devices_used = _evaluate_code(
        cur, code_clean, payload.deviceId, ip, payload.appId or "default", now
    )
    conn.commit()
    conn.close()

    if not ok:
        raise HTTPException(status_code=status_code, detail=detail_msg)

    max_dev = row["max_devices"]
    return {
        "success": True,
        "valid": True,
        "code": code_clean,
        "expires_at": row["expires_at"],
        "max_devices": "unlimited" if max_dev is None else max_dev,
        "devices_used": devices_used,
    }


@app.get("/api/client/config")
def client_config():
    return {
        "flagsReady": True,
        "serviceKnown": True,
        "serviceHealthy": True,
        "deviceStatusKnown": True,
        "deviceAllowed": True,
        "syncAvailable": True,
    }


def _handle_client_key(payload: ClientControlPayload, request: Request):
    ip = get_client_ip(request)
    now = datetime.now(timezone.utc)
    code_clean = (payload.code or "").strip()
    dev_id = payload.device_id or "unknown-device"
    app_label = payload.model or payload.platform or "QUTHM"

    conn = get_db()
    cur = conn.cursor()

    ok, _, detail_msg, row, devices_used = _evaluate_code(
        cur, code_clean, dev_id, ip, app_label, now
    )
    conn.commit()
    conn.close()

    if not ok:
        return {
            "success": False,
            "valid": False,
            "flagsReady": False,
            "serviceKnown": True,
            "serviceHealthy": True,
            "deviceStatusKnown": True,
            "deviceAllowed": False,
            "syncAvailable": False,
            "message": detail_msg,
        }

    max_dev = row["max_devices"]
    return {
        "success": True,
        "valid": True,
        "flagsReady": True,
        "serviceKnown": True,
        "serviceHealthy": True,
        "deviceStatusKnown": True,
        "deviceAllowed": True,
        "syncAvailable": True,
        "code": code_clean,
        "expires_at": row["expires_at"],
        "max_devices": "unlimited" if max_dev is None else max_dev,
        "devices_used": devices_used,
    }


@app.post("/api/client/activate")
def client_activate(payload: ClientControlPayload, request: Request):
    return _handle_client_key(payload, request)


@app.post("/api/client/heartbeat")
def client_heartbeat(payload: ClientControlPayload, request: Request):
    return _handle_client_key(payload, request)


@app.post("/admin/login")
def admin_login(username: str = Form(...), password: str = Form(...)):
    user_ok = hmac.compare_digest(username.strip(), ADMIN_USER)
    pass_ok = hmac.compare_digest(password, ADMIN_TOKEN)
    if user_ok and pass_ok:
        resp = RedirectResponse(url="/admin", status_code=303)
        resp.set_cookie(
            key="laskar_session",
            value=sign_session(ADMIN_USER),
            httponly=True,
            samesite="lax",
            max_age=86400 * 7,
        )
        return resp
    return HTMLResponse(
        render_login("User ou Token / Password incorrect."),
        status_code=401,
    )


@app.get("/admin/logout")
def admin_logout():
    resp = RedirectResponse(url="/admin", status_code=303)
    resp.delete_cookie("laskar_session")
    return resp


@app.get("/admin", response_class=HTMLResponse)
def admin_panel(request: Request):
    cookie = request.cookies.get("laskar_session")
    if not verify_session_cookie(cookie):
        return HTMLResponse(render_login())

    conn = get_db()
    cur = conn.cursor()
    codes = cur.execute(
        "SELECT * FROM activation_codes ORDER BY created_at DESC"
    ).fetchall()
    logs = cur.execute(
        "SELECT * FROM activation_logs ORDER BY id DESC LIMIT 150"
    ).fetchall()
    conn.close()

    device_options = "\n".join(
        [
            f'<option value="{i}">{i} device{"s" if i > 1 else ""}</option>'
            for i in range(1, 21)
        ]
    ) + '\n<option value="unlimited">Illimité</option>'

    codes_rows = ""
    for c in codes:
        max_label = "Illimité" if c["max_devices"] is None else str(c["max_devices"])
        codes_rows += f"""
        <tr>
            <td><span class="badge-violet">{c["code"]}</span></td>
            <td>{c["duration_days"]} j</td>
            <td>{c["expires_at"][:19].replace("T", " ")}</td>
            <td>{max_label}</td>
            <td>
                <form method="post" action="/admin/delete" style="display:inline;">
                    <input type="hidden" name="code" value="{c["code"]}" />
                    <button class="del-btn" type="submit">Supprimer</button>
                </form>
            </td>
        </tr>
        """

    logs_rows = ""
    for l in logs:
        logs_rows += f"""
        <tr>
            <td>{l["created_at"][:19].replace("T", " ")}</td>
            <td><span class="badge-violet">{l["code"]}</span></td>
            <td>{l["ip_address"] or "-"}</td>
            <td>{l["device_id"] or "-"}</td>
            <td>{l["status"]}</td>
        </tr>
        """

    return f"""
    <!DOCTYPE html>
    <html lang="fr">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Panel LaskarXMike</title>
        {BASE_STYLES}
    </head>
    <body>
        <div class="container">
            <div class="topbar">
                <div>
                    <h1>Panel LaskarXMike</h1>
                    <div class="subtitle" style="margin:0;">Création de tokens, durée, devices &amp; suivi IP</div>
                </div>
                <a class="logout-link" href="/admin/logout">Déconnexion</a>
            </div>

            <div class="card">
                <h2>Créer un token / code d'activation</h2>
                <form method="post" action="/admin/create">
                    <label>Token / Code (laisser vide pour génération aléatoire)</label>
                    <input type="text" name="code" placeholder="Ex: LASKAR-VIP-01" />

                    <label>Durée (en jours)</label>
                    <input type="number" name="duration_days" min="1" value="30" required />

                    <label>Nombre de devices</label>
                    <select name="max_devices">
                        {device_options}
                    </select>

                    <button class="primary-btn" type="submit">Créer le token</button>
                </form>
            </div>

            <div class="card">
                <h2>Tokens créés</h2>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Token / Code</th>
                                <th>Durée</th>
                                <th>Expire (UTC)</th>
                                <th>Devices</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody>{codes_rows}</tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div class="card-head">
                    <h2>Connexions &amp; IP des utilisateurs</h2>
                    <form method="post" action="/admin/clean-invalid" style="display:inline;">
                        <button class="clean-btn" type="submit">Enlever les "invalid"</button>
                    </form>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead>
                            <tr>
                                <th>Date (UTC)</th>
                                <th>Token / Code</th>
                                <th>Adresse IP</th>
                                <th>Device ID</th>
                                <th>Résultat</th>
                            </tr>
                        </thead>
                        <tbody>{logs_rows}</tbody>
                    </table>
                </div>
            </div>
        </div>
    </body>
    </html>
    """


@app.post("/admin/create")
def admin_create_code(
    request: Request,
    code: str = Form(""),
    duration_days: int = Form(...),
    max_devices: str = Form("1"),
):
    cookie = request.cookies.get("laskar_session")
    if not verify_session_cookie(cookie):
        return HTMLResponse(render_login(), status_code=401)

    now = datetime.now(timezone.utc)
    final_code = code.strip()
    if not final_code:
        final_code = "LM-" + secrets.token_hex(4).upper()

    expires_at = (now + timedelta(days=duration_days)).isoformat()
    parsed_max = None if max_devices == "unlimited" else int(max_devices)

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT OR REPLACE INTO activation_codes (code, duration_days, expires_at, max_devices, active, created_at)
        VALUES (?, ?, ?, ?, 1, ?)
        """,
        (final_code, duration_days, expires_at, parsed_max, now.isoformat()),
    )
    conn.commit()
    sync_backup_from_db(conn)
    conn.close()

    return RedirectResponse(url="/admin", status_code=303)


@app.post("/admin/delete")
def admin_delete_code(request: Request, code: str = Form(...)):
    cookie = request.cookies.get("laskar_session")
    if not verify_session_cookie(cookie):
        return HTMLResponse(render_login(), status_code=401)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM activation_codes WHERE code = ?", (code.strip(),))
    conn.commit()
    sync_backup_from_db(conn)
    conn.close()

    return RedirectResponse(url="/admin", status_code=303)


@app.post("/admin/clean-invalid")
def admin_clean_invalid(request: Request):
    cookie = request.cookies.get("laskar_session")
    if not verify_session_cookie(cookie):
        return HTMLResponse(render_login(), status_code=401)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM activation_logs WHERE status = 'invalid'")
    conn.commit()
    conn.close()

    return RedirectResponse(url="/admin", status_code=303)


class JokerUnlockPayload(BaseModel):
    mode: Optional[str] = "code"
    code: Optional[str] = ""
    device_id: Optional[str] = "JOKER294-DEVICE-UNKNOWN"
    platform: Optional[str] = "android"
    device_name: Optional[str] = "JOKER294 Android"


@app.post("/api/v6/unlock")
def joker_v6_unlock(payload: JokerUnlockPayload, request: Request):
    ip = get_client_ip(request)
    now = datetime.now(timezone.utc)
    code_clean = (payload.code or "").strip()
    dev_id = payload.device_id or "JOKER294-DEVICE-UNKNOWN"
    app_label = payload.device_name or "JOKER294"

    conn = get_db()
    cur = conn.cursor()

    ok, _, detail_msg, row, devices_used = _evaluate_code(
        cur, code_clean, dev_id, ip, app_label, now
    )
    conn.commit()
    conn.close()

    if not ok:
        return {
            "authorized": False,
            "success": False,
            "valid": False,
            "message": detail_msg,
        }

    max_dev = row["max_devices"]
    return {
        "authorized": True,
        "success": True,
        "valid": True,
        "code": code_clean,
        "expires_at": row["expires_at"],
        "max_devices": "unlimited" if max_dev is None else max_dev,
        "devices_used": devices_used,
        "keys": {},
    }
