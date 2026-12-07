"""Sample Python snippets with intentional vulnerabilities and safe patterns for Stage I testing.

NOTE: Never execute or deploy this file; it exists solely as static-analysis test input.
"""

import sqlite3
import subprocess


def get_user_vulnerable(username: str):
    """True positive: SQL injection via string formatting."""
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


def run_ping_vulnerable(host: str):
    """True positive: Command injection via shell=True."""
    return subprocess.run(f"ping -c 1 {host}", shell=True, check=False)


def get_default_status_safe():
    """False-positive candidate: constant SQL query with no user input."""
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    table_name = "health_status"
    query = "SELECT status FROM " + table_name
    cursor.execute(query)
    return cursor.fetchall()
