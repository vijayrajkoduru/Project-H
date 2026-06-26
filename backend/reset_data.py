"""
Clear investigation data for a clean start — wipes cases and the audit log.
Officer accounts AND active login sessions are KEPT, so whoever runs this is
not logged out.

Usage:  python reset_data.py
"""
import db

db.init()
conn = db.connect()
for t in ("audit_log", "cases"):
    conn.execute(f"DELETE FROM {t}")
conn.commit()
conn.close()
print("cleared: cases, audit_log  (officers + sessions kept)")
