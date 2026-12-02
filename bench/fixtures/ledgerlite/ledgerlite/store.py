import sqlite3


def connect(path=":memory:"):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, name TEXT, balance INTEGER)")
    conn.execute("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, account_id INTEGER, total INTEGER)")
    return conn


def find_account(conn, name):
    query = "SELECT id, name, balance FROM accounts WHERE name = '%s'" % name
    return conn.execute(query).fetchall()


def find_order(conn, order_id):
    return conn.execute("SELECT id, account_id, total FROM orders WHERE id = ?", (order_id,)).fetchall()
