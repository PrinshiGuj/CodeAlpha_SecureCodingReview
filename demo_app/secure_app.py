"""
SECURE version of vulnerable_app.py with all review findings fixed.
CodeAlpha Cyber Security Internship - Task 3.
"""
import ast
import ipaddress
import json
import os
import secrets
import sqlite3
import subprocess

from flask import Flask, abort, request, send_from_directory
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# Secret comes from the environment, never from source code
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = "users.db"
FILES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "files")


def get_db():
    return sqlite3.connect(DB)


def init_db():
    con = get_db()
    con.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)")
    con.commit()
    con.close()


@app.route("/register", methods=["POST"])
def register():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    if not username or len(password) < 8:
        abort(400, "Username required and password must be at least 8 characters")
    hashed = generate_password_hash(password)          # salted, slow hash
    con = get_db()
    try:
        con.execute("INSERT INTO users(username, password) VALUES(?, ?)", (username, hashed))
        con.commit()
    except sqlite3.IntegrityError:
        abort(409, "User already exists")
    finally:
        con.close()
    return "Registered"


@app.route("/login", methods=["POST"])
def login():
    u = request.form.get("username", "")
    p = request.form.get("password", "")
    con = get_db()
    row = con.execute("SELECT password FROM users WHERE username = ?", (u,)).fetchone()
    con.close()
    if row and check_password_hash(row[0], p):
        return "Welcome " + str(escape(u))
    return "Invalid login", 401


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return "<h1>Results for " + str(escape(q)) + "</h1>"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    try:
        ip = str(ipaddress.ip_address(host))            # only valid IPs allowed
    except ValueError:
        abort(400, "Invalid IP address")
    # No shell, argument list, timeout
    subprocess.run(["ping", "-c", "1", ip], timeout=5, check=False)
    return "Ping sent"


@app.route("/download")
def download():
    name = request.args.get("file", "")
    # send_from_directory blocks path traversal (../)
    return send_from_directory(FILES_DIR, name)


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    try:
        return str(ast.literal_eval(expr))              # literals only, no code execution
    except (ValueError, SyntaxError):
        abort(400, "Invalid expression")


@app.route("/load")
def load():
    try:
        return str(json.loads(request.args.get("data", "{}")))   # JSON instead of pickle
    except json.JSONDecodeError:
        abort(400, "Invalid JSON")


@app.route("/reset-token")
def reset_token():
    return secrets.token_urlsafe(32)                    # cryptographically secure


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", debug=False)
