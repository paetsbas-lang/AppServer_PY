import http.client
import io
import json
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


# 1. Sans session -> 401
status, _, _, _ = req("GET", "/")
check("acces refuse sans session", status == 401)

# 2. Mauvais mot de passe -> 401
body, headers = multipart({"password": (None, "wrong")})
status, _, _, _ = req("POST", "/login", body, headers)
check("mauvais mot de passe refuse", status == 401)

# 3. Bon mot de passe -> 303 + cookie
body, headers = multipart({"password": (None, "test123")})
status, _, set_cookie, _ = req("POST", "/login", body, headers)
cookie = re.search(r"session=([0-9a-f]+)", set_cookie).group(1)
check("connexion acceptee", status == 303 and bool(cookie))

# 4. Dashboard
status, _, _, data = req("GET", "/", cookie=cookie)
check("dashboard affiche", status == 200 and b"Mes applications" in data)
csrf = re.search(rb'name="csrf" value="([0-9a-f]+)"', data).group(1).decode()

# 5. Import avec CSRF invalide -> 403
with open("examples/demo-app/index.html", "rb") as fh:
    html_bytes = fh.read()
body, headers = multipart({"csrf": (None, "INVALID"), "file": ("demo.html", html_bytes)})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import refuse sans CSRF", status == 403)

# 6. Import .html valide -> 303
body, headers = multipart({"csrf": (None, csrf), "name": (None, "Demo HTML"), "file": ("demo.html", html_bytes)})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import .html accepte", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
app1 = re.search(rb'href="/apps/([0-9a-f]{16})/"', data).group(1).decode()
check("application listee", b"Demo HTML" in data)

# 7. Import .zip
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as zf:
    zf.writestr("demo-app/index.html", html_bytes)
    zf.writestr("demo-app/style.css", "body{margin:0}")
    zf.writestr("demo-app/app.js", "console.log('ok')")
body, headers = multipart({"csrf": (None, csrf), "file": ("demo.zip", buf.getvalue())})
status, _, _, _ = req("POST", "/import", body, headers, cookie)
check("import .zip accepte", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
ids = re.findall(rb'href="/apps/([0-9a-f]{16})/"', data)
app2 = [i.decode() for i in ids if i.decode() != app1][0]

# 8. Ouverture de l'app zip : index remonte, assets servis
status, _, _, data = req("GET", "/apps/%s/" % app2, cookie=cookie)
check("index.html servi", status == 200 and "démonstration".encode("utf-8") in data)
status, _, _, data = req("GET", "/apps/%s/style.css" % app2, cookie=cookie)
check("asset css servi", status == 200 and b"margin" in data)

# 9. Traversee de chemin -> 404
status, _, _, _ = req("GET", "/apps/%s/../../app.py" % app2, cookie=cookie)
check("traversee de chemin bloquee", status == 404)

# 10. Export -> zip valide avec les fichiers, sans metadata.json
status, _, disp, data = req("GET", "/export/%s" % app2, cookie=cookie)
zf = zipfile.ZipFile(io.BytesIO(data))
names = zf.namelist()
check("export zip valide", status == 200 and "index.html" in names and "style.css" in names
      and "metadata.json" not in names, str(names))

# 11. Suppression
body, headers = multipart({"csrf": (None, csrf)})
status, _, _, _ = req("POST", "/delete/%s" % app1, body, headers, cookie)
check("suppression acceptee", status == 303)
status, _, _, data = req("GET", "/", cookie=cookie)
check("application supprimee", ("Demo HTML".encode() not in data))

# 12. Deconnexion puis acces refuse
body, headers = multipart({"csrf": (None, csrf)})
status, _, _, _ = req("POST", "/logout", body, headers, cookie)
status, _, _, _ = req("GET", "/", cookie=cookie)
check("deconnexion effective", status == 401)

print()
if failures:
    raise SystemExit("ECHECS: %s" % failures)
print("Tous les tests passent.")
