from flask import Flask, request, render_template, redirect
import sqlite3

app = Flask(__name__)
DB = "honeypot.db"
MAX_FAILS = 5

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS attempts
            (id INTEGER PRIMARY KEY, ip TEXT, username TEXT,
             success INTEGER, time TEXT DEFAULT CURRENT_TIMESTAMP)""")
        c.execute("""CREATE TABLE IF NOT EXISTS blocked
            (ip TEXT PRIMARY KEY, time TEXT DEFAULT CURRENT_TIMESTAMP)""")

@app.before_request
def check_blocked():
    if request.path.startswith(("/dashboard", "/unblock")):
        return
    with db() as c:
        row = c.execute("SELECT 1 FROM blocked WHERE ip=?", (request.remote_addr,)).fetchone()
    if row:
        return "Your IP address has been blocked.", 403

@app.route("/", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        ip = request.remote_addr
        user = request.form.get("username", "")
        pw = request.form.get("password", "")
        ok = (user == "admin" and pw == "secret123")   # demo login
        with db() as c:
            c.execute("INSERT INTO attempts (ip, username, success) VALUES (?,?,?)",
                      (ip, user, int(ok)))
            if ok:
                return "Login successful!"
            fails = c.execute(
                "SELECT COUNT(*) FROM attempts WHERE ip=? AND success=0 "
                "AND time > datetime('now','-10 minutes')", (ip,)).fetchone()[0]
            if fails >= MAX_FAILS:
                c.execute("INSERT OR IGNORE INTO blocked (ip) VALUES (?)", (ip,))
                return "Too many failed attempts. Your IP has been blocked.", 403
        msg = "Invalid username or password"
    return render_template("login.html", msg=msg)

@app.route("/dashboard")
def dashboard():
    with db() as c:
        attempts = c.execute("SELECT * FROM attempts ORDER BY id DESC LIMIT 50").fetchall()
        blocked = c.execute("SELECT * FROM blocked").fetchall()
    return render_template("dashboard.html", attempts=attempts, blocked=blocked)

@app.route("/unblock/<ip>")
def unblock(ip):   # for testing only
    with db() as c:
        c.execute("DELETE FROM blocked WHERE ip=?", (ip,))
    return redirect("/dashboard")

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)