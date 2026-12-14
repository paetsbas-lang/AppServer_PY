# Serveur d'applications HTML privé

Serveur d'applications en **Python pur (stdlib, aucune dépendance)** qui stocke vos applications HTML en privé, derrière un mot de passe, avec boutons **Importer** et **Exporter**.

## Fonctionnalités

- 🔒 Accès protégé par mot de passe (sessions cookies HttpOnly, CSRF sur toutes les actions)
- 📥 **Import** d'une application : fichier `.html` unique ou archive `.zip` (site multi-fichiers : css, js, images…)
- 📤 **Export** de n'importe quelle application en `.zip`
- ▶️ Ouverture de chaque application directement dans le navigateur (servie en privé)
- 🗑️ Suppression d'une application
- Données stockées localement dans `data/apps/` (jamais envoyées ailleurs)

## Lancement

```bash
python3 app.py
```

Puis ouvrez http://127.0.0.1:8000 et connectez-vous.

Par défaut le mot de passe est `changeme` — changez-le :

```bash
APP_SERVER_PASSWORD="mon-mot-de-passe" python3 app.py
```

### Variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `APP_SERVER_PASSWORD` | `changeme` | Mot de passe d'accès |
| `HOST` | `127.0.0.1` | Adresse d'écoute (`0.0.0.0` pour le réseau local) |
| `PORT` | `8000` | Port d'écoute |

## Format d'import

- **`.html`** : importé tel quel comme page d'entrée.
- **`.zip`** : décompressé ; si l'archive contient un dossier racine unique, son contenu est remonté à la racine. Le point d'entrée doit être `index.html` (ou, à défaut, un unique fichier `.html`, renommé automatiquement en `index.html`).

Un exemple prêt à importer se trouve dans `examples/demo-app/` (compressez-le en zip ou importez `index.html` directement).

## Format d'export

Chaque application peut être téléchargée en `.zip` via le bouton **Exporter** ; l'archive peut être réimportée telle quelle.

## Sécurité

- Toutes les pages et fichiers applicatifs exigent une session valide : rien n'est public.
- Protection contre les traversées de chemin (`..`) et les archives suspectes ; taille max : 200 Mo par import.
- ⚠️ En HTTP simple, le mot de passe circule en clair : pour un usage au-delà du poste local, placez le serveur derrière un reverse-proxy HTTPS (nginx, Caddy…).

## Structure des données

```
data/apps/<id>/metadata.json   # nom + date d'import
data/apps/<id>/index.html      # point d'entrée + fichiers de l'application
```
