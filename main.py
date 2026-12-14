import os
import sqlite3
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI()

API_KEY = os.getenv("API_KEY", "hvs_88cf027b0455101e085a3a70cfcc5b7cb9834f677c57a073")
DB_PATH = "codes.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS activation_codes (
            code TEXT PRIMARY KEY,
            app_id TEXT NOT NULL,
            device_id TEXT
        )
    """)
    cursor.execute(
        "INSERT OR IGNORE INTO activation_codes (code, app_id, device_id) VALUES (?, ?, ?)",
        ("TEST-2026", "MOUHAMADSARAH", None)
    )
    conn.commit()
    conn.close()

init_db()

class ValidateRequest(BaseModel):
    code: str
    deviceId: str
    appId: str

@app.post("/api/v1/validate")
def validate_code(payload: ValidateRequest, x_api_key: str | None = Header(default=None)):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Clé API invalide")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT app_id, device_id FROM activation_codes WHERE code = ?",
        (payload.code,)
    )
    row = cursor.fetchone()

    if not row or row[0] != payload.appId:
        conn.close()
        return {"success": True, "valid": False}

    saved_device_id = row[1]

    if saved_device_id is None:
        cursor.execute(
            "UPDATE activation_codes SET device_id = ? WHERE code = ?",
            (payload.deviceId, payload.code)
        )
        conn.commit()
        conn.close()
        return {"success": True, "valid": True}

    conn.close()
    return {"success": True, "valid": (saved_device_id == payload.deviceId)}
