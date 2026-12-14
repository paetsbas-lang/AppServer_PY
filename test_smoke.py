import http.client
import io
import re
import zipfile

HOST, PORT = "127.0.0.1", 8123


def req(method, path, body=None, headers=None, cookie=None):
    headers = dict(headers or {})
    if cookie:
        headers["Cookie"] = "session=" + cookie
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    set_cookie = resp.getheader("Set-Cookie")
    conn.close()
    return resp.status, resp.getheader("Location"), set_cookie, data


def multipart(fields):
    boundary = "----testboundary42"
    out = io.BytesIO()
    for name, (filename, payload) in fields.items():
        out.write(("--%s\r\n" % boundary).encode())
        if filename is not None:
            out.write(('Content-Disposition: form-data; name="%s"; filename="%s"\r\n'
                       "Content-Type: application/octet-stream\r\n\r\n" % (name, filename)).encode())
        else:
            out.write(('Content-Disposition: form-data; name="%s"\r\n\r\n' % name).encode())
        out.write(payload if isinstance(payload, bytes) else payload.encode())
        out.write(b"\r\n")
    out.write(("--%s--\r\n" % boundary).encode())
    return out.getvalue(), {"Content-Type": "multipart/form-data; boundary=%s" % boundary}


failures = []


def check(label, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + label + (" " + extra if extra else ""))
    if not ok:
        failures.append(label)


# 1. Sans session -> redirection vers /login
status, loc, _, _ = req("GET", "/")
check("acces sans session redirige vers login", status == 303 and loc == "/login")

# 2. Page d'inscription accessible
status, _, _, data = req("GET", "/register")
check("page inscription affichee", status == 200 and b"Creer un compte" in data)

# 3. Inscription : mot de passe trop court refuse
body, headers = multipart({"username": (None, "alice"), "password": (None, "123")})
status, _, _, data = req("POST", "/register", body, headers)
check("mot de passe trop court refuse", status == 400)

# 4. Inscription : identifiant invalide refuse
body, headers = multipart({"username": (None, "a!b@c"), "password": (None, "secret123")})
status, _, _, data = req("POST", "/register", body, headers)
check("identifiant invalide refuse", status == 400)

# 5. Inscription valide -> session creee
body, headers = multipart({"username": (None, "alice"), "password": (None, "secret123")})
status, loc, set_cookie, _ = req("POST", "/register", body, headers)
alice_cookie = re.search(r"session=([0-9a-f]+)", set_cookie).group(1)
check("inscription valide", status == 303 and loc == "/" and bool(alice_cookie))

# 6. Doublon refuse
body, headers = multipart({"username": (None, "alice"), "password": (None, "autre456")})
status, _, _, _ = req("POST", "/register", body, headers)
check("doublon refuse", status == 400)

# 7. Mauvais mot de passe -> 401
body, headers = multipart({"username": (None, "alice"), "password": (None, "mauvais")})
status, _, _, _ = req("POST", "/login", body, headers)
check("mauvais mot de passe refuse", status == 401)

# 8. Connexion valide
body, headers = multipart({"username": (None, "alice"), "password": (None, "secret123")})
status, _, set_cookie, _ = req("POST", "/login", body, headers)
cookie = re.search(r"session=([0-9a-f]+)", set_cookie).group(1)
check("connexion valide", status == 303 and bool(cookie))

# 9. Dashboard : vide, avec nom du compte
status, _, _, data = req("GET", "/", cookie=cookie)
check("dashboard affiche le compte", status == 200 and b"compte alice" in data)
csrf = re.search(rb'name="csrf" value="([0-9a-f]+)"', data).group(1).decode()

# 10. Import avec CSRF invalide -> 403
with open("examples/demo-app/index.html", "rb") as fh:
    html_bytes = fh.read()
body, headers = multipart({"csrf": (None, "INVALID"), "file": ("demo.html", html_bytes)})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import refuse sans CSRF", status == 403)

# 11. Import .html valide -> 303, avec nom personnalise
body, headers = multipart({"csrf": (None, csrf), "name": (None, "Demo HTML"), "file": ("demo.html", html_bytes)})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import .html accepte", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
app1 = re.search(rb'href="/apps/([0-9a-f]{16})/"', data).group(1).decode()
check("application listee avec son nom", b"Demo HTML" in data)

# 12. Import .zip
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as zf:
    zf.writestr("demo-app/index.html", html_bytes)
    zf.writestr("demo-app/style.css", "body{margin:0}")
    zf.writestr("demo-app/app.js", "console.log('ok')")
body, headers = multipart({"csrf": (None, csrf), "file": ("demo.zip", buf.getvalue())})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import .zip accepte", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
ids = [i.decode() for i in re.findall(rb'href="/apps/([0-9a-f]{16})/"', data)]
app2 = [i for i in ids if i != app1][0]

# 13. Ouverture de l'app zip : index remonte, assets servis
status, _, _, data = req("GET", "/apps/%s/" % app2, cookie=cookie)
check("index.html servi", status == 200 and "démonstration".encode("utf-8") in data)
status, _, _, data = req("GET", "/apps/%s/style.css" % app2, cookie=cookie)
check("asset css servi", status == 200 and b"margin" in data)

# 14. Traversee de chemin -> 404
status, _, _, _ = req("GET", "/apps/%s/../../app.py" % app2, cookie=cookie)
check("traversee de chemin bloquee", status == 404)

# 15. Export -> zip valide sans metadata.json
status, _, disp, data = req("GET", "/export/%s" % app2, cookie=cookie)
zf = zipfile.ZipFile(io.BytesIO(data))
names = zf.namelist()
check("export zip valide", status == 200 and "index.html" in names and "style.css" in names
      and "metadata.json" not in names, str(names))

# 16. Isolement entre comptes : bob ne voit pas les apps d'alice
body, headers = multipart({"username": (None, "bob"), "password": (None, "secret456")})
status, _, set_cookie, _ = req("POST", "/register", body, headers)
bob_cookie = re.search(r"session=([0-9a-f]+)", set_cookie).group(1)
status, _, _, bob_data = req("GET", "/apps/%s/" % app2, cookie=bob_cookie)
check("app d'un autre compte inaccessible", status == 404)
status, _, _, bob_data = req("GET", "/export/%s" % app2, cookie=bob_cookie)
check("export d'un autre compte inaccessible", status == 404)
status, _, _, bob_data = req("GET", "/", cookie=bob_cookie)
check("dashboard de bob vide", status == 200 and b"Aucune application" in bob_data)

# 17. Suppression
body, headers = multipart({"csrf": (None, csrf)})
status, _, _, _ = req("POST", "/delete/%s" % app1, body, headers, cookie)
check("suppression acceptee", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
check("application supprimee", ("Demo HTML".encode() not in data))

# 18. Deconnexion puis acces refuse
body, headers = multipart({"csrf": (None, csrf)})
status, _, _, _ = req("POST", "/logout", body, headers, cookie)
status, _, _, _ = req("GET", "/", cookie=cookie)
check("deconnexion effective", status == 303)

print()
if failures:
    raise SystemExit("ECHECS: %s" % failures)
print("Tous les tests passent.")
