# -*- coding: utf-8 -*-
"""
vulnerable_demo.py
PoC con vulnerabilidades comunes (OWASP Top 10) para que las reporte SonarCloud.
NO USAR EN PRODUCCIÓN. SOLO DEMO EDUCATIVA.

Requisitos (entorno local):
  pip install flask requests pyyaml
"""

from flask import Flask, request, make_response
import sqlite3
import subprocess
import requests
import pickle  # VULN: deserialización insegura
import base64
import hashlib  # VULN: criptografía débil (MD5)
import tempfile  # VULN: mktemp (TOCTOU)
import logging
import os
import yaml      # VULN: yaml.load sin Loader
import random    # VULN: RNG no criptográfico para tokens
import string

# =========================
# VULN: secretos hardcodeados
# =========================
SECRET_KEY = "dev-secret-key-123"          # VULN: hardcoded secret
DB_USER = "admin"                          # VULN
DB_PASSWORD = "P@ssw0rd!"                  # VULN
THIRDPARTY_API_TOKEN = "sk_live_abcdef"    # VULN

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY  # VULN: clave débil en código

logging.basicConfig(level=logging.DEBUG, format="%(levelname)s:%(message)s")

# =========================
# DB setup (demo)
# =========================
def init_db():
    conn = sqlite3.connect("demo.db")
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT)")
    cur.execute("DELETE FROM users")
    cur.execute("INSERT INTO users (username, password_hash) VALUES ('admin', ?)",
                (hashlib.md5("admin123".encode("utf-8")).hexdigest(),))  # VULN: MD5
    conn.commit()
    return conn

DB_CONN = init_db()

# =========================
# 1) Reflected XSS
# =========================
@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # VULN: reflejamos entrada del usuario sin escapar → XSS
    html = f"<h1>Hola, {name}!</h1>"  # VULN
    resp = make_response(html)
    return resp

# =========================
# 2) SQL Injection
# =========================
@app.route("/user")
def user_lookup():
    username = request.args.get("username", "")
    cur = DB_CONN.cursor()
    # VULN: concatenación directa en SQL → SQLi
    sql = f"SELECT id, username FROM users WHERE username = '{username}'"  # VULN
    logging.debug(f"Ejecutando SQL inseguro: {sql}")  # VULN: log de consulta
    rows = cur.execute(sql).fetchall()
    return {"results": rows}

# =========================
# 3) Command Injection
# =========================
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    cmd = f"ping -c 1 {host}"  # VULN: comando incluye entrada del usuario
    logging.debug(f"Ejecutando: {cmd}")
    try:
        # VULN: shell=True permite inyección de comandos
        out = subprocess.check_output(cmd, shell=True)  # VULN
        return {"output": out.decode("utf-8", errors="ignore")}
    except Exception as e:
        return {"error": str(e)}, 500

# =========================
# 4) SSRF + TLS deshabilitado
# =========================
@app.route("/fetch")
def fetch():
    url = request.args.get("url", "http://example.com")
    try:
        # VULN: verify=False deshabilita verificación TLS + posible SSRF
        requests.packages.urllib3.disable_warnings()  # VULN: ocultar advertencias
        r = requests.get(url, verify=False, timeout=3)  # VULN
        return {"status": r.status_code, "content": r.text[:200]}
    except Exception as e:
        return {"error": str(e)}, 500

# =========================
# 5) Path Traversal
# =========================
@app.route("/read")
def read_file():
    path = request.args.get("path", "README.md")
    try:
        # VULN: sin validación del path → directory traversal
        with open(path, "r", encoding="utf-8", errors="ignore") as f:  # VULN
            return {"content": f.read(200)}
    except Exception as e:
        return {"error": str(e)}, 404

# =========================
# 6) Insecure Deserialization (pickle)
# =========================
@app.route("/deserialize")
def deserialize():
    b64 = request.args.get("b64", "")
    try:
        data = base64.b64decode(b64)
        # VULN: pickle.loads puede ejecutar código arbitrario
        obj = pickle.loads(data)  # VULN
        return {"type": str(type(obj)), "repr": repr(obj)[:200]}
    except Exception as e:
        return {"error": str(e)}, 400

# =========================
# 7) YAML load inseguro
# =========================
@app.route("/yaml", methods=["POST"])
def yaml_upload():
    body = request.data or b""
    try:
        # VULN: yaml.load sin Loader seguro puede ejecutar constructores arbitrarios
        data = yaml.load(body, Loader=None)  # VULN
        return {"parsed": str(data)[:200]}
    except Exception as e:
        return {"error": str(e)}, 400

# =========================
# 8) eval() de entrada del usuario
# =========================
@app.route("/calc")
def calc():
    expr = request.args.get("expr", "1+1")
    # VULN: eval de entrada del usuario → RCE
    try:
        result = eval(expr)  # VULN
        return {"result": result}
    except Exception as e:
        return {"error": str(e)}, 400

# =========================
# 9) Weak crypto + logging de secreto
# =========================
@app.route("/hash")
def weak_hash():
    pw = request.args.get("pw", "password")
    logging.debug(f"[DEBUG] hashing password: {pw}")  # VULN: fuga de secreto en logs
    h = hashlib.md5(pw.encode("utf-8")).hexdigest()   # VULN: MD5 inseguro
    return {"md5": h}

# =========================
# 10) Temp file inseguro (TOCTOU)
# =========================
@app.route("/temp")
def write_temp():
    content = request.args.get("content", "demo")
    # VULN: mktemp es inseguro (race condition)
    name = tempfile.mktemp(prefix="poc_", suffix=".txt")  # VULN
    with open(name, "w", encoding="utf-8") as f:
        f.write(content)
    return {"tmp_path": name}

# =========================
# 11) Token inseguro (no criptográfico)
# =========================
@app.route("/token")
def token():
    length = int(request.args.get("n", "16"))
    # VULN: random.choice no es criptográficamente seguro
    tok = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(length))  # VULN
    return {"token": tok}

# =========================
# 12) CORS y cookies inseguras (demostración rápida)
# =========================
@app.after_request
def add_insecure_headers(resp):
    # VULN: Permitir origenes arbitrarios
    resp.headers["Access-Control-Allow-Origin"] = "*"  # VULN (dependiendo del contexto)
    return resp

@app.route("/setcookie")
def set_cookie():
    resp = make_response({"ok": True})
    # VULN: cookie sin HttpOnly/Secure/SameSite
    resp.set_cookie("session", "insegura", httponly=False, secure=False, samesite=None)  # VULN
    return resp

# =========================
# 13) Información sensible en excepciones (error handling pobre)
# =========================
@app.route("/divide")
def divide():
    a = float(request.args.get("a", "1"))
    b = float(request.args.get("b", "0"))
    try:
        return {"result": a / b}
    except Exception as e:
        # VULN: revelar detalles de error al cliente
        return {"error": repr(e)}, 500  # VULN

# =========================
# 14) Endpoint que registra credenciales
# =========================
@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    pw = request.form.get("pw", "")
    # VULN: loggear credenciales
    logging.info(f"Login attempt user={user} pw={pw}")  # VULN
    return {"status": "ok", "user": user}

# =========================
# Run (debug=True)
# =========================
if __name__ == "__main__":
    # VULN: debug=True expone el Werkzeug debugger (RCE en algunos escenarios)
    app.run(host="0.0.0.0", port=5000, debug=True)  # VULN
