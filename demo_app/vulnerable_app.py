"""
INTENTIONALLY VULNERABLE Flask app - for secure code review practice only.
DO NOT deploy. CodeAlpha Cyber Security Internship - Task 3.
"""
import base64
import hashlib
import os
import pickle
import random
import sqlite3

from flask import Flask, request

app = Flask(__name__)
app.secret_key = "supersecret123"
ADMIN_PASSWORD = "admin@123"
DB = "users.db"


def get_db():
    return sqlite3.connect(DB)


def init_db():
    con = get_db()
    con.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    con.commit()
    con.close()


@app.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = hashlib.md5(request.form["password"].encode()).hexdigest()
    con = get_db()
    con.execute("INSERT INTO users(username, password) VALUES('%s', '%s')" % (username, password))
    con.commit()
    return "Registered"


@app.route("/login", methods=["POST"])
def login():
    u = request.form["username"]
    p = hashlib.md5(request.form["password"].encode()).hexdigest()
    query = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
    row = get_db().execute(query).fetchone()
    return "Welcome " + u if row else "Invalid login"


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return "<h1>Results for " + q + "</h1>"


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    os.system("ping -c 1 " + host)
    return "Ping sent"


@app.route("/download")
def download():
    name = request.args.get("file")
    with open("files/" + name, "rb") as f:
        return f.read()


@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    return str(eval(expr))


@app.route("/load")
def load():
    data = request.args.get("data", "")
    return str(pickle.loads(base64.b64decode(data)))


@app.route("/reset-token")
def reset_token():
    return str(random.randint(100000, 999999))


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", debug=True)
