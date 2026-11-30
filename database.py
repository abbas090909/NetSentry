
import sqlite3
import json

DB_NAME = "netsentry.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def initialize_db():
    conn = get_connection()
    cursor = conn.cursor()

    # Create scans table for new installations
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            summary TEXT,
            findings TEXT,
            cve_results TEXT DEFAULT '[]'
        )
    """)

    # Migrate existing databases safely
    cursor.execute("PRAGMA table_info(scans)")
    columns = [column[1] for column in cursor.fetchall()]

    if "cve_results" not in columns:
        cursor.execute("""
            ALTER TABLE scans
            ADD COLUMN cve_results TEXT DEFAULT '[]'
        """)

    conn.commit()
    conn.close()


def save_scan(target, summary, findings, cve_results=None):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans (
            target,
            summary,
            findings,
            cve_results
        )
        VALUES (?, ?, ?, ?)
    """, (
        target,
        json.dumps(summary),
        json.dumps(findings),
        json.dumps(cve_results if cve_results is not None else [])
    ))

    conn.commit()
    conn.close()


def get_history():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, target, scan_date, summary, findings
        FROM scans
        ORDER BY id DESC
    """)

    rows = cursor.fetchall()
    conn.close()

    return rows


def safe_json_load(value, default):
    try:
        return json.loads(value) if value else default
    except (json.JSONDecodeError, TypeError):
        return default


def get_latest_scan():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT target, summary, findings, cve_results
        FROM scans
        ORDER BY id DESC
        LIMIT 1
    """)

    row = cursor.fetchone()
    conn.close()

    if row is None:
        return None

    return {
        "target": row[0],
        "hosts": safe_json_load(row[1], []),
        "findings": safe_json_load(row[2], []),
        "cve_results": safe_json_load(row[3], [])
    }
