# Mes applications — stockage privé (2 versions)

## 1. Application 100 % HTML : `mes-applications.html`

**Un seul fichier, sans serveur.** Double-cliquez dessus (ou servez-le en HTTPS) : l'application tourne entièrement dans votre navigateur.

- 👤 Comptes avec mot de passe (PBKDF2-SHA256 via l'API WebCrypto), session fermée à la fermeture de l'onglet
- 📥 Import de fichiers `.html` (bouton ou glisser-déposer, fichiers multiples)
- 📤 Export : téléchargement `.html` individuel + **sauvegarde complète** en `.json` (réimportable pour restaurer)
- ▶️ Ouverture de chaque application dans un nouvel onglet (via Blob URL)
- 🗑️ Suppression, ajout d'un exemple intégré
- 🔒 Tout est stocké dans le `localStorage` du navigateur, par compte ; rien ne sort de votre machine

**Limites** : stockage ≈ 5 Mo par navigateur ; données liées à ce navigateur (pas de synchro multi-appareils, utilisez la sauvegarde `.json`) ; les comptes ne protègent que contre un accès occasionnel à votre navigateur, pas contre quelqu'un qui a accès à votre session.

Tests : `node test_html_app.js` (shim DOM minimal, sans dépendance).

## 2. Serveur Python : `app.py`

Serveur d'applications en **Python pur (stdlib, aucune dépendance)** : chaque **compte** dispose de son propre espace privé pour stocker ses applications HTML, avec boutons **Importer** et **Exporter**.

## Fonctionnalités (serveur)

- 👤 **Comptes utilisateurs** : inscription (`/register`) et connexion (`/login`) ; chaque compte ne voit que **ses** applications
- 🔒 Mots de passe hachés (PBKDF2-SHA256, 200 000 itérations, sel aléatoire), sessions cookies HttpOnly, CSRF, blocage après 5 tentatives échouées
- 📥 **Import** d'une application : fichier `.html` unique ou archive `.zip` (site multi-fichiers : css, js, images…)
- 📤 **Export** de n'importe quelle application en `.zip`
- ▶️ Ouverture de chaque application directement dans le navigateur (servie en privé)
- 🗑️ Suppression d'une application
- Données stockées localement dans `data/` (jamais envoyées ailleurs)

## Lancement

```bash
python3 app.py
```

Puis ouvrez http://127.0.0.1:8000, cliquez **Créer un compte**, connectez-vous et importez vos fichiers.

Désactiver l'inscription publique (ex. comptes créés uniquement en ligne de commande) :

```bash
ALLOW_REGISTRATION=0 python3 app.py
```

### Variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Adresse d'écoute (`0.0.0.0` pour le réseau local) |
| `PORT` | `8000` | Port d'écoute |
| `ALLOW_REGISTRATION` | `1` | `0` pour désactiver la création de comptes via l'interface |

### Créer un compte en ligne de commande (inscription désactivée)

```python
python3 -c "import app; app.create_user('alice', 'mot-de-passe')"
```

## Format d'import

- **`.html`** : importé tel quel comme page d'entrée.
- **`.zip`** : décompressé ; si l'archive contient un dossier racine unique, son contenu est remonté à la racine. Le point d'entrée doit être `index.html` (ou, à défaut, un unique fichier `.html`, renommé automatiquement en `index.html`).

Un exemple prêt à importer se trouve dans `examples/demo-app/`.

## Format d'export

Chaque application peut être téléchargée en `.zip` via le bouton **Exporter** ; l'archive peut être réimportée telle quelle.

## Sécurité

- Toutes les pages et fichiers applicatifs exigent une session valide : rien n'est public, et les applications d'un compte sont inaccessibles aux autres comptes.
- Protection contre les traversées de chemin (`..`) et les archives suspectes ; taille max : 200 Mo par import.
- ⚠️ En HTTP simple, le mot de passe circule en clair : pour un usage au-delà du poste local, placez le serveur derrière un reverse-proxy HTTPS (nginx, Caddy…).

## Structure des données

```
data/users.json                 # comptes (sels + hachages)
data/apps/<compte>/<id>/metadata.json   # nom + date d'import
data/apps/<compte>/<id>/index.html      # point d'entrée + fichiers de l'application
```

> Migration depuis la v1 (mot de passe unique) : déplacez les dossiers de `data/apps/<id>/` vers `data/apps/<compte>/<id>/`.
