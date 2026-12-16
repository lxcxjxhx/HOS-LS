"""Fixture: only safe patterns; must produce zero findings."""

import os
import subprocess
from flask import render_template


def safe(cursor, user_id, host):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    subprocess.run(["ping", host])
    password = os.getenv("DB_PASSWORD")
    return render_template("index.html"), password
