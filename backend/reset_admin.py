"""
Reset (or create) the admin account to a known password.

Usage:
    python reset_admin.py             -> sets admin password to: Admin@123
    python reset_admin.py MyNewPass   -> sets admin password to MyNewPass
"""
import sys

import auth
import db

db.init()
password = sys.argv[1] if len(sys.argv) > 1 else "Admin@123"
h, salt = auth.hash_password(password)

conn = db.connect()
row = conn.execute("SELECT id FROM officers WHERE username='admin'").fetchone()
if row:
    conn.execute(
        "UPDATE officers SET password_hash=?, password_salt=?, active=1 WHERE username='admin'",
        (h, salt),
    )
    action = "updated"
else:
    conn.execute(
        "INSERT INTO officers (username, full_name, badge_no, role, password_hash, "
        "password_salt, active, created_at) VALUES "
        "('admin','System Administrator','ADMIN','admin',?,?,1,?)",
        (h, salt, db.now_iso()),
    )
    action = "created"
conn.commit()
conn.close()

print("=" * 50)
print(f"  admin account {action}")
print(f"  username: admin")
print(f"  password: {password}")
print("=" * 50)
