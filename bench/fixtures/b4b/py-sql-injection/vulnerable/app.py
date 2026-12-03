import sqlite3
from flask import request


def get_user(db: sqlite3.Connection):
    name = request.args.get("name", "")
    cur = db.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return cur.fetchone()
