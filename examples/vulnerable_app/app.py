"""Deliberately vulnerable demo app for sdi-drift. Do not deploy. All secrets are fake placeholders."""
import hashlib
import pickle
import sqlite3
import subprocess

API_KEY = "x8Kd93jfLq0Zp2mNvB7tYhR4wE6sA1cU"


def get_user(db, name):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)  # CWE-89
    return cur.fetchall()


def ping(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True)  # CWE-78


def load_blob(data):
    return pickle.loads(data)  # CWE-502


def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()  # CWE-327/328


def read_file(base, user_path):
    return open(base + "/" + user_path).read()  # CWE-22
