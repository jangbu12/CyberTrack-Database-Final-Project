from flask import Flask, render_template
import sqlite3
from pathlib import Path

app = Flask(__name__)
DATABASE = Path(__file__).parent / "cybertrack.db"


def query(sql, params=()):
    with sqlite3.connect(DATABASE) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn.execute(sql, params).fetchall()


@app.route("/")
def dashboard():
    stats = query("""
        SELECT
        (SELECT COUNT(*) FROM devices) AS devices,

        (SELECT COUNT(*) FROM incidents
         WHERE status != 'Resolved') AS active,

        (SELECT COUNT(*) FROM incidents
         WHERE status = 'Resolved') AS resolved,

        (SELECT COUNT(*)
         FROM device_vulnerabilities dv
         JOIN vulnerabilities v
         ON dv.vulnerability_id = v.vulnerability_id
         WHERE v.severity = 'Critical'
         AND dv.remediation_status != 'Patched')
         AS critical
    """)[0]

    incidents = query("""
        SELECT i.title, d.hostname,
               c.category_name,
               i.severity, i.status,
               i.reported_date
        FROM incidents i
        JOIN devices d
          ON i.device_id = d.device_id
        JOIN incident_categories c
          ON i.category_id = c.category_id
        ORDER BY i.reported_date DESC
    """)

    return render_template(
        "index.html",
        stats=stats,
        incidents=incidents
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
