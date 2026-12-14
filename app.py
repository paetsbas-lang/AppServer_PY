#!/usr/bin/env python3
"""Serveur d'applications HTML prive avec comptes utilisateurs.

Chaque compte possede son propre espace de stockage pour ses applications
HTML (fichier .html ou archive .zip), avec boutons d'import et d'export.

Utilisation :
    python3 app.py
Variables d'environnement :
    HOST               adresse d'ecoute (defaut 127.0.0.1)
    PORT               port d'ecoute (defaut 8000)
    ALLOW_REGISTRATION 0 pour desactiver la creation de comptes (defaut 1)
"""

import hashlib
import hmac
import html
import io
import json
import mimetypes
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
APPS_DIR = os.path.join(DATA_DIR, "apps")
USERS_FILE = os.path.join(DATA_DIR, "users.json")
SESSION_TTL = 12 * 3600
MAX_UPLOAD = 200 * 1024 * 1024
MAX_ZIP_UNCOMPRESSED = 500 * 1024 * 1024
PBKDF2_ITERATIONS = 200_000
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 60

HOST = os.environ.get("HOST", "127.0.0.1")
ALLOW_REGISTRATION = os.environ.get("ALLOW_REGISTRATION", "1") != "0"

os.makedirs(APPS_DIR, exist_ok=True)

_sessions = {}
_failed_logins = {}
_lock = threading.Lock()
_users_lock = threading.Lock()


def load_users():
    if not os.path.isfile(USERS_FILE):
        return {}
    try:
        with open(USERS_FILE, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_users(users):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(users, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, USERS_FILE)


def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def create_user(username, password):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,31}", username):
        raise ValueError("Identifiant invalide : 2 a 32 caracteres (lettres, chiffres, . _ -).")
    if len(password) < 6:
        raise ValueError("Le mot de passe doit contenir au moins 6 caracteres.")
    with _users_lock:
        users = load_users()
        if username in users:
            raise ValueError("Cet identifiant existe deja.")
        salt_hex, hash_hex = hash_password(password)
        users[username] = {"salt": salt_hex, "hash": hash_hex, "created": int(time.time())}
        save_users(users)
    os.makedirs(os.path.join(APPS_DIR, username), exist_ok=True)
    return username


def verify_user(username, password):
    username = (username or "").strip().lower()
    users = load_users()
    user = users.get(username)
    if not user:
        return None
    _salt_hex, hash_hex = hash_password(password, user["salt"])
    if hmac.compare_digest(hash_hex, user["hash"]):
        return username
    return None


def register_failed_login(username):
    entry = _failed_logins.get(username, [0, 0.0])
    entry[0] += 1
    if entry[0] >= MAX_FAILED_LOGINS:
        entry = [0, time.time() + LOCKOUT_SECONDS]
    _failed_logins[username] = entry
    return entry[1]


def login_locked_until(username):
    entry = _failed_logins.get(username)
    return entry[1] if entry and entry[1] > time.time() else None


def clear_failed_logins(username):
    _failed_logins.pop(username, None)


def create_session(username):
    token = secrets.token_hex(32)
    with _lock:
        _sessions[token] = {
            "expires": time.time() + SESSION_TTL,
            "csrf": secrets.token_hex(16),
            "user": username,
        }
    return token


def get_session(token):
    if not token:
        return None
    with _lock:
        session = _sessions.get(token)
        if not session or session["expires"] < time.time():
            _sessions.pop(token, None)
            return None
        session["expires"] = time.time() + SESSION_TTL
        return session


def destroy_session(token):
    with _lock:
        _sessions.pop(token, None)


def user_dir(username):
    return os.path.join(APPS_DIR, username)


def list_apps(username):
    apps = []
    directory = user_dir(username)
    if not os.path.isdir(directory):
        return apps
    for app_id in sorted(os.listdir(directory)):
        meta_path = os.path.join(directory, app_id, "metadata.json")
        if os.path.isfile(meta_path):
            try:
                with open(meta_path, encoding="utf-8") as fh:
                    apps.append(json.load(fh))
            except (OSError, ValueError):
                pass
    return apps


def get_app(username, app_id):
    if not re.fullmatch(r"[0-9a-f]{16}", app_id or ""):
        return None
    app_dir = os.path.join(user_dir(username), app_id)
    meta_path = os.path.join(app_dir, "metadata.json")
    if not os.path.isfile(meta_path):
        return None
    try:
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return None
    return app_id, app_dir, meta


def safe_join(root, relative):
    root = os.path.realpath(root)
    target = os.path.realpath(os.path.join(root, relative))
    return target if target == root or target.startswith(root + os.sep) else None


def extract_zip(zf, dest_dir):
    total = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        name = info.filename.replace("\\", "/")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError("Archive invalide : chemin suspect (%s)" % name)
        total += info.file_size
        if total > MAX_ZIP_UNCOMPRESSED:
            raise ValueError("Archive trop volumineuse une fois decomprimee")
    zf.extractall(dest_dir)


def normalize_app_dir(directory):
    """Renvoie une erreur eventuelle, en normalisant l'arborescence de l'application."""
    entries = [e for e in os.listdir(directory) if e != "metadata.json"]
    if len(entries) == 1 and os.path.isdir(os.path.join(directory, entries[0])):
        inner = os.path.join(directory, entries[0])
        for item in os.listdir(inner):
            shutil.move(os.path.join(inner, item), os.path.join(directory, item))
        os.rmdir(inner)
    if os.path.isfile(os.path.join(directory, "index.html")):
        return None
    html_files = [e for e in os.listdir(directory)
                  if e.lower().endswith(".html") and os.path.isfile(os.path.join(directory, e))]
    if len(html_files) == 1:
        os.rename(os.path.join(directory, html_files[0]), os.path.join(directory, "index.html"))
        return None
    return "Aucun index.html trouve a la racine de l'application."


def import_app(username, display_name, upload_name, payload):
    app_id = secrets.token_hex(8)
    tmp_dir = tempfile.mkdtemp(dir=DATA_DIR)
    app_dir = os.path.join(user_dir(username), app_id)
    try:
        lower = (upload_name or "").lower()
        if lower.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(payload)) as zf:
                extract_zip(zf, tmp_dir)
            os.rename(tmp_dir, app_dir)
            error = normalize_app_dir(app_dir)
            if error:
                raise ValueError(error)
        elif lower.endswith((".html", ".htm")):
            os.makedirs(app_dir)
            with open(os.path.join(app_dir, "index.html"), "wb") as fh:
                fh.write(payload)
        else:
            raise ValueError("Format non supporte : envoyez un fichier .html ou .zip")
        tmp_dir = None
        name = (display_name or "").strip() \
            or os.path.splitext(os.path.basename(upload_name or "application"))[0] \
            or "application"
        with open(os.path.join(app_dir, "metadata.json"), "w", encoding="utf-8") as fh:
            json.dump({"id": app_id, "name": name, "created": int(time.time())}, fh, ensure_ascii=False)
        return app_id
    finally:
        if tmp_dir and os.path.isdir(tmp_dir):
            shutil.rmtree(tmp_dir, ignore_errors=True)


def export_app(app_dir):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(app_dir):
            for filename in files:
                if filename == "metadata.json":
                    continue
                full = os.path.join(root, filename)
                zf.write(full, os.path.relpath(full, app_dir))
    return buffer.getvalue()


def parse_multipart(content_type, body):
    match = re.search(r'boundary="?([^";]+)"?', content_type)
    if not match:
        return {}
    boundary = ("--" + match.group(1)).encode()
    fields = {}
    for part in body.split(boundary):
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if not part or part == b"--":
            continue
        raw_headers, sep, payload = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        disposition = ""
        for line in raw_headers.split(b"\r\n"):
            key, _, value = line.partition(b":")
            if key.decode("latin-1").strip().lower() == "content-disposition":
                disposition = value.decode("latin-1").strip()
        name_match = re.search(r'name="([^"]*)"', disposition)
        if not name_match:
            continue
        file_match = re.search(r'filename="([^"]*)"', disposition)
        fields[name_match.group(1)] = {
            "data": payload,
            "filename": file_match.group(1) if file_match else None,
        }
    return fields


PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, sans-serif; background: #10141c; color: #e6e9ef; }}
  main {{ max-width: 960px; margin: 0 auto; padding: 2rem 1rem; }}
  h1 {{ font-size: 1.5rem; }}
  .card {{ background: #1a2030; border: 1px solid #2a3348; border-radius: 12px; padding: 1.25rem; margin-bottom: 1rem; }}
  .apps {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 1rem; }}
  .app h2 {{ margin: 0 0 .25rem; font-size: 1.05rem; word-break: break-all; }}
  .app small {{ color: #8b94a7; }}
  .actions {{ display: flex; gap: .5rem; margin-top: .9rem; flex-wrap: wrap; }}
  button, .btn {{ background: #3b6ef5; color: #fff; border: 0; border-radius: 8px;
       padding: .5rem .9rem; font-size: .9rem; cursor: pointer; text-decoration: none; display: inline-block; }}
  button.secondary {{ background: #2a3348; }}
  button.danger {{ background: #b3384c; }}
  input[type=password], input[type=text] {{ width: 100%; padding: .55rem; border-radius: 8px;
       border: 1px solid #2a3348; background: #10141c; color: #e6e9ef; }}
  label {{ display: block; margin: .75rem 0 .25rem; font-size: .9rem; color: #aeb6c6; }}
  .error {{ color: #ff8fa0; margin-top: .75rem; }}
  .empty {{ color: #8b94a7; }}
  form.inline {{ display: inline; }}
  a.link {{ color: #7fa7ff; }}
</style>
</head>
<body>
<main>{body}</main>
</body>
</html>"""


def page(title, body):
    return PAGE.format(title=html.escape(title), body=body)


def login_page(error="", notice=""):
    message = '<p class="error">%s</p>' % html.escape(error) if error else ""
    info = '<p style="color:#7fe0a7">%s</p>' % html.escape(notice) if notice else ""
    register = '<p><a class="link" href="/register">Creer un compte</a></p>' if ALLOW_REGISTRATION else ""
    return page("Connexion", """
<h1>Serveur d'applications prive</h1>
<div class="card">
  <form method="post" action="/login">
    <label for="username">Identifiant</label>
    <input type="text" id="username" name="username" autofocus required autocomplete="username">
    <label for="password">Mot de passe</label>
    <input type="password" id="password" name="password" required autocomplete="current-password">
    <label>&nbsp;</label>
    <button type="submit">Se connecter</button>
  </form>
  %s%s%s
</div>""" % (message, info, register))


def register_page(error=""):
    message = '<p class="error">%s</p>' % html.escape(error) if error else ""
    return page("Creer un compte", """
<h1>Creer un compte</h1>
<div class="card">
  <form method="post" action="/register">
    <label for="username">Identifiant (2 a 32 caracteres)</label>
    <input type="text" id="username" name="username" autofocus required autocomplete="username">
    <label for="password">Mot de passe (6 caracteres minimum)</label>
    <input type="password" id="password" name="password" required autocomplete="new-password">
    <label>&nbsp;</label>
    <button type="submit">Creer le compte</button>
  </form>
  %s
  <p><a class="link" href="/login">Deja un compte ? Se connecter</a></p>
</div>""" % message)


def dashboard(session, apps, message="", error=""):
    notice = ""
    if message:
        notice = '<p class="card" style="color:#7fe0a7">%s</p>' % html.escape(message)
    if error:
        notice += '<p class="error">%s</p>' % html.escape(error)
    cards = []
    for app in apps:
        cards.append("""
<div class="card app">
  <h2>%s</h2>
  <small>Importe le %s</small>
  <div class="actions">
    <a class="btn" href="/apps/%s/">Ouvrir</a>
    <a class="btn secondary" href="/export/%s">Exporter</a>
    <form class="inline" method="post" action="/delete/%s">
      <input type="hidden" name="csrf" value="%s">
      <button type="submit" class="danger">Supprimer</button>
    </form>
  </div>
</div>""" % (html.escape(app.get("name", app["id"])),
             time.strftime("%d/%m/%Y %H:%M", time.localtime(app.get("created", 0))),
             app["id"], app["id"], app["id"], session["csrf"]))
    listing = ('<div class="apps">%s</div>' % "".join(cards)) if cards else \
        '<p class="empty">Aucune application stockee. Importez votre premier fichier .html ou .zip ci-dessus.</p>'
    return page("Mes applications", """
<div style="display:flex;justify-content:space-between;align-items:center">
  <h1>Mes applications <small style="color:#8b94a7;font-size:.9rem">— compte %s</small></h1>
  <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="%s">
    <button type="submit" class="secondary">Deconnexion</button>
  </form>
</div>
<div class="card">
  <h2 style="margin-top:0">Importer une application</h2>
  <form method="post" action="/import" enctype="multipart/form-data">
    <input type="hidden" name="csrf" value="%s">
    <label for="file">Fichier (.html ou .zip)</label>
    <input type="text" id="file_display" placeholder="Aucun fichier choisi" disabled>
    <input type="file" id="file" name="file" accept=".html,.htm,.zip" required
           style="margin-top:.5rem" onchange="document.getElementById('file_display').value=this.files[0]?this.files[0].name:''">
    <label for="name">Nom (optionnel)</label>
    <input type="text" id="name" name="name" placeholder="Mon application">
    <label>&nbsp;</label>
    <button type="submit">Importer</button>
  </form>
</div>
%s
%s
""" % (html.escape(session["user"]), session["csrf"], session["csrf"], notice, listing))


class Handler(BaseHTTPRequestHandler):
    server_version = "ServeurApps/2.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def send_bytes(self, status, payload, content_type, disposition=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def send_html(self, status, body):
        self.send_bytes(status, body.encode("utf-8"), "text/html; charset=utf-8")

    def redirect(self, location, token=None):
        self.send_response(303)
        self.send_header("Location", location)
        if token:
            self.send_header("Set-Cookie", "session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d"
                             % (token, SESSION_TTL))
        self.end_headers()

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_UPLOAD:
            raise ValueError("Fichier trop volumineux (max %d Mo)" % (MAX_UPLOAD // (1024 * 1024)))
        return self.rfile.read(length)

    def current_session(self):
        header = self.headers.get("Cookie", "")
        token = None
        for piece in header.split(";"):
            key, _, value = piece.strip().partition("=")
            if key == "session":
                token = value
        return token, get_session(token)

    def require_auth(self):
        token, session = self.current_session()
        if not session:
            self.redirect("/login")
            return None, None
        return token, session

    def check_csrf(self, session, fields):
        return fields.get("csrf", {}).get("data", b"").decode() == session["csrf"]

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/login":
            token, session = self.current_session()
            if session:
                self.redirect("/")
            else:
                self.send_html(200, login_page())
            return

        if path == "/register":
            if not ALLOW_REGISTRATION:
                self.send_html(403, page("Refuse", "<h1>Creation de comptes desactivee</h1>"))
                return
            self.send_html(200, register_page())
            return

        token, session = self.require_auth()
        if not session:
            return

        if path == "/" or path == "/apps":
            self.send_html(200, dashboard(session, list_apps(session["user"])))
            return

        if path == "/logout":
            destroy_session(token)
            self.redirect("/login")
            return

        match = re.fullmatch(r"/export/([0-9a-f]{16})", path)
        if match:
            found = get_app(session["user"], match.group(1))
            if not found:
                self.send_html(404, page("Introuvable", "<h1>Application introuvable</h1>"))
                return
            app_id, app_dir, meta = found
            payload = export_app(app_dir)
            filename = quote("%s.zip" % meta.get("name", app_id))
            self.send_bytes(200, payload, "application/zip",
                            "attachment; filename*=UTF-8''%s" % filename)
            return

        match = re.fullmatch(r"/apps/([0-9a-f]{16})(/.*)?", path)
        if match:
            found = get_app(session["user"], match.group(1))
            if not found:
                self.send_html(404, page("Introuvable", "<h1>Application introuvable</h1>"))
                return
            _app_id, app_dir, _meta = found
            relative = unquote(match.group(2) or "/").lstrip("/")
            if not relative or relative.endswith("/"):
                relative = (relative + "index.html").lstrip("/")
            target = safe_join(app_dir, relative)
            if not target or not os.path.isfile(target):
                self.send_html(404, page("Introuvable", "<h1>Fichier introuvable</h1>"))
                return
            content_type = mimetypes.guess_type(target)[0] or "application/octet-stream"
            if content_type.startswith("text/") or content_type in ("application/javascript", "application/json"):
                content_type += "; charset=utf-8"
            with open(target, "rb") as fh:
                self.send_bytes(200, fh.read(), content_type)
            return

        self.send_html(404, page("Introuvable", "<h1>Page introuvable</h1>"))

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        token, session = self.current_session()

        if path == "/login":
            fields = parse_multipart(self.headers.get("Content-Type", ""), self.read_body())
            username = fields.get("username", {}).get("data", b"").decode().strip().lower()
            locked = login_locked_until(username)
            if locked:
                self.send_html(429, login_page(error="Trop de tentatives. Reessayez dans %d secondes."
                                                        % max(1, int(locked - time.time()))))
                return
            verified = verify_user(username, fields.get("password", {}).get("data", b"").decode())
            if verified:
                clear_failed_logins(username)
                self.redirect("/", create_session(verified))
            else:
                register_failed_login(username)
                self.send_html(401, login_page(error="Identifiant ou mot de passe incorrect."))
            return

        if path == "/register":
            if not ALLOW_REGISTRATION:
                self.send_html(403, page("Refuse", "<h1>Creation de comptes desactivee</h1>"))
                return
            fields = parse_multipart(self.headers.get("Content-Type", ""), self.read_body())
            username = fields.get("username", {}).get("data", b"").decode()
            password = fields.get("password", {}).get("data", b"").decode()
            try:
                created = create_user(username, password)
            except ValueError as exc:
                self.send_html(400, register_page(error=str(exc)))
                return
            self.redirect("/", create_session(created))
            return

        if not session:
            self.send_html(401, login_page(error="Session expiree. Connectez-vous."))
            return

        if path == "/logout":
            if self.check_csrf(session, parse_multipart(self.headers.get("Content-Type", ""), self.read_body())):
                destroy_session(token)
            self.redirect("/login")
            return

        content_type = self.headers.get("Content-Type", "")
        body = self.read_body()

        if path == "/import":
            fields = parse_multipart(content_type, body)
            if not self.check_csrf(session, fields):
                self.send_html(403, page("Refuse", "<h1>Token CSRF invalide</h1>"))
                return
            upload = fields.get("file")
            if not upload or not upload.get("filename"):
                self.send_html(400, dashboard(session, list_apps(session["user"]),
                                              error="Aucun fichier recu."))
                return
            try:
                import_app(session["user"],
                           fields.get("name", {}).get("data", b"").decode(),
                           upload["filename"], upload["data"])
            except (ValueError, zipfile.BadZipFile, OSError) as exc:
                self.send_html(400, dashboard(session, list_apps(session["user"]), error=str(exc)))
                return
            self.redirect("/")
            return

        match = re.fullmatch(r"/delete/([0-9a-f]{16})", path)
        if match:
            fields = parse_multipart(content_type, body)
            if not self.check_csrf(session, fields):
                self.send_html(403, page("Refuse", "<h1>Token CSRF invalide</h1>"))
                return
            found = get_app(session["user"], match.group(1))
            if found:
                shutil.rmtree(found[1], ignore_errors=True)
            self.redirect("/")
            return

        self.send_html(404, page("Introuvable", "<h1>Page introuvable</h1>"))


def main():
    server = ThreadingHTTPServer((HOST, int(os.environ.get("PORT", "8000"))), Handler)
    print("Serveur demarre sur http://%s:%d" % (HOST, server.server_address[1]))
    print("Creation de comptes : %s" % ("activee" if ALLOW_REGISTRATION else "desactivee"))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
