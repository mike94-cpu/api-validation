import sqlite3
from datetime import datetime, timedelta, timezone

DB_PATH = "activations.db"

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

cur.execute("""
CREATE TABLE IF NOT EXISTS activation_codes (
    code TEXT PRIMARY KEY,
    duration_days INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    device_id TEXT,
    app_id TEXT,
    active INTEGER DEFAULT 1
)
""")

code = input("Entrez votre code personnalisé (ex: MS-VIP-2026): ").strip()
days = int(input("Durée de validité en jours (ex: 7, 30, 365): ").strip())
app_id = input("App ID (optionnel, Entrée pour ignorer): ").strip() or None

expires_at = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()

cur.execute("""
INSERT OR REPLACE INTO activation_codes (code, duration_days, expires_at, app_id, active)
VALUES (?, ?, ?, ?, 1)
""", (code, days, expires_at, app_id))

conn.commit()
conn.close()

print(f"Code enregistré : {code} | Durée : {days} jour(s) | Expire le (UTC) : {expires_at}")
