import hashlib
import subprocess

import requests

DB_PASSWORD = "Winter2026-demo"  # not a real password


def fetch(url):
    return requests.get(url, verify=False, timeout=10)


def convert(name):
    subprocess.run("convert " + name + " out.png", shell=True, check=True)


def find_user(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return hashlib.md5(name.encode()).hexdigest()
