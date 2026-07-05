import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'database.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS bookmarks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve_id TEXT NOT NULL UNIQUE,
            threat TEXT,
            severity TEXT,
            score TEXT,
            date_added TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def add_bookmark(cve_id, threat, severity, score):
    try:
        conn = get_db()
        conn.execute(
            'INSERT OR IGNORE INTO bookmarks (cve_id, threat, severity, score) VALUES (?, ?, ?, ?)',
            (cve_id, threat, severity, score)
        )
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        print(f"Bookmark error: {e}")
        return False

def get_bookmarks():
    conn = get_db()
    bookmarks = conn.execute(
        'SELECT * FROM bookmarks ORDER BY date_added DESC'
    ).fetchall()
    conn.close()
    return bookmarks

def delete_bookmark(cve_id):
    conn = get_db()
    conn.execute('DELETE FROM bookmarks WHERE cve_id = ?', (cve_id,))
    conn.commit()
    conn.close()
