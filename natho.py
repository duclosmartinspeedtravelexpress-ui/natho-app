# =========================================================
# NATHO — Plateforme d'apprentissage de l'allemand A1
# Version finale stable : Sidebar + W-Fragen + Audio
# + Apprendre à parler + Essentiels A1 + Mode nuit + Menu mobile
# + NOM/AKK (Nominativ vs Akkusativ) + NEFERTI (bot Sprechen)
# v4.1 : correctifs (sécurité, playlists, progression, Goethe, Neferti, contenu)
# v5.1 : Hören-Training — Prüfungsmodus à plusieurs voix (écoutes limitées), Zahlen-Drill, écoute active en playlist, traduction au choix
# v5.0 : Simulation Sprechen A1 (Teil 1, 2, 3) à 3 voix — Herr Wagner, Sankara et Nefertiti — avec 50 ou 10 cartes chacun, traduction au choix, playlist
# v4.9 : page Playlists — ajout des 500 verbes, du dictionnaire (A à Z) et du Guide, avec « Lire tout »
# v4.8 : écran éteint — chaque élément de playlist est un MP3 assemblé par le serveur (préparé à l'avance), plus rien à calculer sur le téléphone
# v4.7 : lecture en arrière-plan fiable (voix serveur intégrée sans gTTS, un fichier audio de 5,5 s+ par élément pour les commandes de l'écran de verrouillage), test de la voix dans l'admin
# v4.6 : écoute écran éteint (lecteur type Spotify + barre de défilement), dictionnaire FR→DE de 3000+ mots, installation directe de l'app, CSS mobile
# v4.5 : bouton « Télécharger l'app » (APK Android) + page « 500 verbes » français → allemand
# v4.4 : examen Goethe A1 refait (Hören 3 Teile, Lesen 4, Schreiben 2, Sprechen 3), tout en allemand, noté sur 100
# v4.3 : Neferti (recommencer, présentation unique, micro à envoi manuel) + Guide (alphabet, 450 verbes, séparables, Perfekt)
# v4.2 : sécurité renforcée, cours Datif/Génitif, Neferti intelligente (1000+ questions), dialogues uniques
# =========================================================

import os
import sqlite3
import hashlib
import secrets
import json
import random
import re
import stat
import hmac
import threading
import unicodedata
import base64
import time
from html import escape as h
from urllib.parse import urlparse
from collections import deque
from datetime import datetime, timedelta
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
from flask import (Flask, request, session, redirect, url_for,
                   g, flash, jsonify,
                   get_flashed_messages, send_file, make_response)

try:
    from gtts import gTTS
except Exception:
    gTTS = None
# v4.7 : la voix serveur marche même sans gTTS (voix intégrée). NATHO_TTS=off pour la couper.
TTS_OK = os.environ.get("NATHO_TTS", "").strip().lower() != "off"

# ---------------------------------------------------------
# CONFIG
# ---------------------------------------------------------
DATA_DIR = "/app/data"
DB_PATH = os.path.join(DATA_DIR, "natho.db")

try:
    os.makedirs(DATA_DIR, exist_ok=True)
    os.chmod(DATA_DIR, stat.S_IRWXU | stat.S_IRWXG | stat.S_IRWXO)
except Exception as e:
    print("Attention dossier data :", e)

def _load_secret():
    """Clé de session STABLE : variable NATHO_SECRET, sinon fichier persistant dans /app/data
    (plus de déconnexion générale à chaque déploiement, identique pour tous les workers)."""
    env = os.environ.get("NATHO_SECRET")
    if env:
        return env
    path = os.path.join(DATA_DIR, ".secret_key")
    for _ in range(5):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                val = fh.read().strip()
            if val:
                return val
        except Exception:
            pass
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            val = secrets.token_hex(32)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(val)
            return val
        except FileExistsError:
            time.sleep(0.2)
        except Exception as e:
            print("Attention clé secrète :", e)
            break
    return secrets.token_hex(32)

APP_SECRET = _load_secret()

app = Flask(__name__)
app.secret_key = APP_SECRET
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("NATHO_COOKIE_SECURE") or os.environ.get("RAILWAY_ENVIRONMENT")),
    MAX_CONTENT_LENGTH=1024 * 1024,
    PERMANENT_SESSION_LIFETIME=timedelta(days=14),
    SESSION_COOKIE_NAME="natho_session",
    JSON_AS_ASCII=False,
)

# ---------------------------------------------------------
# BASE DE DONNÉES
# ---------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=30)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA busy_timeout=30000")
    return g.db

@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()

# Empreinte (SHA-256) de l'ancien mot de passe admin écrit en dur : sert uniquement à le détecter et à le remplacer.
_COMPROMISED_ADMIN_HASH = "0d78ac587831c938635fccd39ed9ad5f21530703a548079554e2a282908c19ae"

ADMIN_EMAIL = "admin@natho.com"
# Mot de passe admin : JAMAIS en clair dans le code, uniquement son empreinte salée (PBKDF2-SHA256, 600 000 itérations).
# Pour le changer : variable NATHO_ADMIN_PASSWORD (Railway) ou la page « Mon compte ».
_ADMIN_BOOT_HASH = "pbkdf2:sha256:600000$osvkAwWrebuOsaAz$c03ae22c9a1cc2694028997b50286730043e1cbdd8784fac2d64e2172f549516"
_ADMIN_ALT_HASH = "pbkdf2:sha256:600000$8yMoOTeQdHUNZNmo$2558dbbe52afe63c27efadf84d7ccb75f20f7652e2caf45ff8144bc1f769d80d"   # variante tolérée tant que le mot de passe initial n'a pas été changé

def _legacy_hash(pwd: str) -> str:
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest()

def hash_pwd(pwd: str) -> str:
    """Hachage salé (PBKDF2-SHA256)."""
    return generate_password_hash(pwd, method="pbkdf2:sha256", salt_length=16)

def _is_legacy_hash(stored: str) -> bool:
    return not (stored or "").startswith(("pbkdf2:", "scrypt:"))

def _admin_alt_ok(row, pwd):
    try:
        return (row["email"] == ADMIN_EMAIL and row["password"] == _ADMIN_BOOT_HASH
                and check_password_hash(_ADMIN_ALT_HASH, pwd))
    except Exception:
        return False

def check_pwd(stored: str, pwd: str) -> bool:
    """Accepte les nouveaux hachages salés ET les anciens SHA-256 (migrés au prochain login réussi)."""
    if not stored:
        return False
    if not _is_legacy_hash(stored):
        try:
            return check_password_hash(stored, pwd)
        except Exception:
            return False
    return hmac.compare_digest(stored, _legacy_hash(pwd))

def init_db():
    try:
        db = sqlite3.connect(DB_PATH, timeout=30)
        try:
            db.execute("PRAGMA journal_mode=WAL")
        except Exception:
            pass
        c = db.cursor()

        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")

        admin_email = ADMIN_EMAIL
        admin_env_pwd = os.environ.get("NATHO_ADMIN_PASSWORD", "")
        c.execute("CREATE TABLE IF NOT EXISTS app_meta (k TEXT PRIMARY KEY, v TEXT)")

        c.execute("SELECT id, password FROM users WHERE email=?", (admin_email,))
        admin_row = c.fetchone()
        boot_done = c.execute("SELECT v FROM app_meta WHERE k='admin_boot_v42'").fetchone() is not None

        if not admin_row:
            first = hash_pwd(admin_env_pwd) if admin_env_pwd else _ADMIN_BOOT_HASH
            c.execute("INSERT INTO users(name,email,password,is_admin) VALUES(?,?,?,1)",
                      ("Admin NATHO", admin_email, first))
            c.execute("INSERT OR REPLACE INTO app_meta(k,v) VALUES('admin_boot_v42','1')")
        else:
            stored = admin_row[1]
            if admin_env_pwd:
                if not check_pwd(stored, admin_env_pwd):
                    c.execute("UPDATE users SET password=? WHERE id=?", (hash_pwd(admin_env_pwd), admin_row[0]))
                c.execute("INSERT OR REPLACE INTO app_meta(k,v) VALUES('admin_boot_v42','1')")
            elif not boot_done:
                # première exécution de cette version : on remet le mot de passe admin voulu (une seule fois)
                c.execute("UPDATE users SET password=? WHERE id=?", (_ADMIN_BOOT_HASH, admin_row[0]))
                c.execute("INSERT OR REPLACE INTO app_meta(k,v) VALUES('admin_boot_v42','1')")
            elif stored == _COMPROMISED_ADMIN_HASH:
                new_pwd = secrets.token_urlsafe(12)
                c.execute("UPDATE users SET password=? WHERE id=?", (hash_pwd(new_pwd), admin_row[0]))
                print("Ancien mot de passe admin remplacé. Nouveau mot de passe temporaire : %s" % new_pwd, flush=True)
            c.execute("UPDATE users SET is_admin=1 WHERE id=?", (admin_row[0],))

        c.execute("""CREATE TABLE IF NOT EXISTS lessons (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            level TEXT DEFAULT 'A1',
            title TEXT NOT NULL,
            french TEXT NOT NULL,
            german TEXT NOT NULL,
            order_index INTEGER DEFAULT 0
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS vocab (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            german TEXT NOT NULL,
            french TEXT NOT NULL
        )""")
        
        c.execute("""CREATE TABLE IF NOT EXISTS dialogues (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            lines_json TEXT NOT NULL
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS progress (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            lesson_id INTEGER NOT NULL,
            listened INTEGER DEFAULT 0,
            completed INTEGER DEFAULT 0,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, lesson_id),
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(lesson_id) REFERENCES lessons(id)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS goethe_exam (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            result_json TEXT NOT NULL,
            taken_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS speak_phrases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            theme TEXT NOT NULL,
            theme_order INTEGER DEFAULT 0,
            fr TEXT NOT NULL,
            de TEXT NOT NULL,
            UNIQUE(fr, de)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS essentials_cards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fiche_num INTEGER NOT NULL UNIQUE,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            explanation TEXT NOT NULL DEFAULT ''
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS speak_playlists (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL,
            key TEXT NOT NULL,
            title TEXT NOT NULL,
            items_json TEXT NOT NULL,
            UNIQUE(kind, key)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS nomakk_sections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sec_num INTEGER NOT NULL UNIQUE,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            explanation TEXT NOT NULL DEFAULT ''
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS nomakk_playlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL UNIQUE,
            title TEXT NOT NULL,
            items_json TEXT NOT NULL
        )""")

        # === NEFERTI : tables (idempotentes, ne touchent pas l'existant) ===
        c.execute("""CREATE TABLE IF NOT EXISTS neferti_scenarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            category TEXT NOT NULL,
            step_key TEXT NOT NULL UNIQUE,
            neferti_de TEXT NOT NULL,
            neferti_fr TEXT NOT NULL,
            expected_de TEXT NOT NULL DEFAULT '',
            keywords TEXT NOT NULL DEFAULT '',
            followup_yes TEXT DEFAULT '',
            followup_no TEXT DEFAULT '',
            memory_key TEXT DEFAULT '',
            order_index INTEGER DEFAULT 0
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS neferti_memory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            mem_key TEXT NOT NULL,
            mem_value TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, mem_key),
            FOREIGN KEY(user_id) REFERENCES users(id)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS neferti_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            fr_text TEXT DEFAULT '',
            de_text TEXT DEFAULT '',
            heard_text TEXT DEFAULT '',
            score INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )""")

        c.execute("""CREATE TABLE IF NOT EXISTS neferti_bank (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cat TEXT NOT NULL,
            q_de TEXT UNIQUE NOT NULL,
            q_fr TEXT NOT NULL,
            a_de TEXT NOT NULL,
            a_fr TEXT NOT NULL,
            kw TEXT DEFAULT '',
            lvl INTEGER DEFAULT 1,
            pos INTEGER DEFAULT 0
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS neferti_asked (
            user_id INTEGER NOT NULL,
            bank_id INTEGER NOT NULL,
            PRIMARY KEY (user_id, bank_id)
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            k TEXT NOT NULL,
            ts REAL NOT NULL
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_login_attempts_k ON login_attempts(k, ts)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_lessons_cat ON lessons(category)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_vocab_cat ON vocab(category)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_neferti_hist_user ON neferti_history(user_id, id)")

        # === SYNCHRONISATION DU CONTENU (idempotente, à chaque démarrage) ===
        # Ajoute ce qui manque et met à jour les fiches / playlists / scénarios modifiés dans le code.
        seed_lessons(c)
        seed_wfragen(c)
        seed_lessons_extra(c)
        seed_dialogues(c)
        seed_vocab(c)
        seed_vocab_extra(c)
        seed_numbers(c)
        seed_speak_phrases(c)
        seed_essentials_cards(c)
        seed_speak_playlists(c)
        seed_nomakk_sections(c)
        seed_nomakk_playlist(c)
        seed_neferti_scenarios(c)
        seed_neferti_bank(c)

        db.commit()
        db.close()
    except Exception as e:
        print("❌ Erreur d'initialisation :", e)
        import traceback
        traceback.print_exc()

# ---------------------------------------------------------
# CONTENU PÉDAGOGIQUE
# ---------------------------------------------------------
# ---------------------------------------------------------
# SYNCHRONISATION DU CONTENU (idempotente : s'exécute à chaque démarrage et
# n'ajoute que ce qui manque, sans jamais supprimer de leçon ni de progression)
# ---------------------------------------------------------
def _sync_lessons(cursor, data):
    existing = {(r[0], r[1]) for r in cursor.execute("SELECT category, german FROM lessons").fetchall()}
    nxt = cursor.execute("SELECT COALESCE(MAX(order_index), -1) FROM lessons").fetchone()[0] + 1
    for cat, de, fr in data:
        if (cat, de) in existing:
            continue
        cursor.execute(
            "INSERT INTO lessons(category,title,french,german,order_index) VALUES(?,?,?,?,?)",
            (cat, de, fr, de, nxt)
        )
        existing.add((cat, de))
        nxt += 1

def _sync_vocab(cursor, data):
    existing = {(r[0], r[1]) for r in cursor.execute("SELECT category, german FROM vocab").fetchall()}
    for cat, de, fr in data:
        if (cat, de) in existing:
            continue
        cursor.execute("INSERT INTO vocab(category, german, french) VALUES(?,?,?)", (cat, de, fr))
        existing.add((cat, de))

NUMBER_WORDS = [
    ("null", "zéro"), ("eins", "un"), ("zwei", "deux"), ("drei", "trois"), ("vier", "quatre"),
    ("fünf", "cinq"), ("sechs", "six"), ("sieben", "sept"), ("acht", "huit"), ("neun", "neuf"),
    ("zehn", "dix"), ("elf", "onze"), ("zwölf", "douze"), ("dreizehn", "treize"),
    ("vierzehn", "quatorze"), ("fünfzehn", "quinze"), ("sechzehn", "seize"),
    ("siebzehn", "dix-sept"), ("achtzehn", "dix-huit"), ("neunzehn", "dix-neuf"), ("zwanzig", "vingt"),
]


# --- Dialogues (50 × 10 répliques, tous différents) ---
DIALOGUES_DATA = [
    ("Au supermarché", [
        ("A", "Entschuldigung, ich suche Reis. Wo finde ich den?", "Excusez-moi, je cherche du riz. Où puis-je en trouver ?"),
        ("B", "Reis steht in Gang vier, im untersten Regal.", "Le riz est dans l'allée quatre, sur l'étagère du bas."),
        ("A", "Haben Sie auch Mehl? Ich möchte heute Abend einen Kuchen backen.", "Avez-vous aussi de la farine ? Je veux faire un gâteau ce soir."),
        ("B", "Mehl finden Sie in Gang drei, gleich neben dem Zucker.", "La farine se trouve dans l'allée trois, juste à côté du sucre."),
        ("A", "Ist der Zucker im Angebot? Da hängt ein gelbes Schild.", "Le sucre est-il en promotion ? Il y a une étiquette jaune."),
        ("B", "Ja, die Packung kostet nur neunundachtzig Cent, aber nur bis Samstag.", "Oui, le paquet ne coûte que quatre-vingt-neuf centimes, mais seulement jusqu'à samedi."),
        ("A", "Dann nehme ich gleich zwei. Wo sind denn die Eier?", "Alors j'en prends deux tout de suite. Et où sont les œufs ?"),
        ("B", "Im Kühlregal ganz hinten, links neben der Butter.", "Au rayon frais tout au fond, à gauche à côté du beurre."),
        ("A", "Prima, jetzt habe ich alles von meiner Einkaufsliste.", "Super, j'ai maintenant tout ce qui était sur ma liste de courses."),
        ("B", "Dann wünsche ich Ihnen viel Spaß beim Backen!", "Alors je vous souhaite beaucoup de plaisir à faire votre gâteau !"),
    ]),
    ("À la gare", [
        ("A", "Verzeihung, mein Zug nach Köln steht nicht mehr auf der Anzeigetafel.", "Pardon, mon train pour Cologne n'apparaît plus sur le panneau d'affichage."),
        ("B", "Der ist leider ausgefallen. Aber um 16:45 Uhr fährt ein Ersatzzug.", "Il a malheureusement été supprimé. Mais un train de remplacement part à 16h45."),
        ("A", "Von welchem Gleis fährt der Ersatzzug ab?", "De quelle voie part le train de remplacement ?"),
        ("B", "Von Gleis neun. Nehmen Sie den Aufzug dort drüben.", "De la voie neuf. Prenez l'ascenseur là-bas."),
        ("A", "Ich habe eine Reservierung. Gilt sie auch für den Ersatzzug?", "J'ai une réservation. Est-elle aussi valable pour le train de remplacement ?"),
        ("B", "Ja, aber einen festen Sitzplatz bekommen Sie leider nicht.", "Oui, mais vous n'aurez malheureusement pas de place assise attribuée."),
        ("A", "Dann komme ich später an. Verpasse ich meinen Anschluss in Köln?", "Alors j'arriverai plus tard. Vais-je rater ma correspondance à Cologne ?"),
        ("B", "Nein, der Zug nach Bonn wartet fünf Minuten auf Anschlussreisende.", "Non, le train pour Bonn attend cinq minutes les voyageurs en correspondance."),
        ("A", "Dann kaufe ich mir noch schnell eine Zeitung für die Fahrt.", "Alors j'achète vite un journal pour le trajet."),
        ("B", "Beeilen Sie sich, der Ersatzzug steht schon am Bahnsteig!", "Dépêchez-vous, le train de remplacement est déjà à quai !"),
    ]),
    ("Au café", [
        ("A", "Na, was darf es heute sein?", "Alors, qu'est-ce que ce sera aujourd'hui ?"),
        ("B", "Einen Cappuccino mit Hafermilch, bitte. Haben Sie die auch?", "Un cappuccino au lait d'avoine, s'il vous plaît. En avez-vous aussi ?"),
        ("A", "Klar, die haben wir. Trinken Sie hier oder nehmen Sie ihn mit?", "Bien sûr, nous en avons. Vous le buvez ici ou vous l'emportez ?"),
        ("B", "Ich bleibe hier. Ich warte auf eine Freundin.", "Je reste ici. J'attends une amie."),
        ("A", "Dann bringe ich ihn Ihnen an den Tisch. Möchten Sie dazu etwas essen?", "Alors je vous l'apporte à la table. Voulez-vous manger quelque chose avec ?"),
        ("B", "Was ist das für ein Gebäck in der Vitrine?", "Qu'est-ce que c'est que cette pâtisserie dans la vitrine ?"),
        ("A", "Das ist Apfelstrudel, noch warm, mit Vanillesoße.", "C'est du strudel aux pommes, encore chaud, avec de la sauce vanille."),
        ("B", "Oh, lecker! Dann bitte zwei Stück, meine Freundin kommt gleich.", "Oh, délicieux ! Alors deux parts, s'il vous plaît, mon amie arrive bientôt."),
        ("A", "Zwei Strudel und einen Cappuccino. Was trinkt Ihre Freundin?", "Deux strudels et un cappuccino. Que boit votre amie ?"),
        ("B", "Das weiß ich noch nicht. Wenn sie zu spät kommt, esse ich beide Stücke allein!", "Je ne sais pas encore. Si elle arrive trop tard, je mangerai les deux parts tout seul !"),
    ]),
    ("Au restaurant", [
        ("A", "Guten Abend, wir haben einen Tisch auf den Namen Okoye reserviert.", "Bonsoir, nous avons réservé une table au nom d'Okoye."),
        ("B", "Ja, bitte folgen Sie mir. Ihr Tisch steht gleich am Fenster.", "Oui, suivez-moi, s'il vous plaît. Votre table est juste près de la fenêtre."),
        ("A", "Ich bin Vegetarier. Gibt es ein Gericht ohne Fleisch?", "Je suis végétarien. Y a-t-il un plat sans viande ?"),
        ("B", "Die Gemüselasagne ist sehr beliebt, sie enthält kein Fleisch.", "Les lasagnes aux légumes sont très appréciées, elles ne contiennent pas de viande."),
        ("A", "Dann nehme ich die Lasagne, und meine Frau isst das Schnitzel mit Pommes.", "Alors je prends les lasagnes, et ma femme mange l'escalope avec des frites."),
        ("B", "Sehr gern. Was darf ich Ihnen zu trinken bringen?", "Très volontiers. Que puis-je vous apporter à boire ?"),
        ("A", "Ein stilles Wasser und eine Apfelschorle, bitte.", "Une eau plate et un jus de pomme pétillant, s'il vous plaît."),
        ("B", "Ich hoffe, es hat Ihnen geschmeckt. Möchten Sie noch einen Nachtisch?", "J'espère que vous avez bien mangé. Voulez-vous encore un dessert ?"),
        ("A", "Es war ausgezeichnet, aber wir sind satt. Wir möchten bitte zahlen.", "C'était excellent, mais nous n'avons plus faim. Nous voudrions payer, s'il vous plaît."),
        ("B", "Das macht achtundvierzig Euro. Ich wünsche Ihnen noch einen schönen Abend!", "Cela fait quarante-huit euros. Je vous souhaite une très bonne soirée !"),
    ]),
    ("À la boulangerie", [
        ("A", "Guten Morgen, Frau Bauer! Sind die Brezeln schon fertig?", "Bonjour, Madame Bauer ! Les bretzels sont-ils déjà prêts ?"),
        ("B", "Noch nicht, sie kommen erst in fünf Minuten aus dem Ofen.", "Pas encore, ils ne sortent du four que dans cinq minutes."),
        ("A", "Kein Problem, ich warte. Ich möchte übrigens auch eine Torte bestellen.", "Pas de problème, j'attends. Je voudrais d'ailleurs aussi commander un gâteau."),
        ("B", "Gern. Für wann brauchen Sie die Torte?", "Volontiers. Pour quand avez-vous besoin du gâteau ?"),
        ("A", "Für Samstagmittag. Mein Sohn wird sechs Jahre alt.", "Pour samedi midi. Mon fils va avoir six ans."),
        ("B", "Wie schön! Soll ich 'Alles Gute' mit Schokolade darauf schreiben?", "Comme c'est beau ! Dois-je écrire « Alles Gute » dessus avec du chocolat ?"),
        ("A", "Ja, und bitte mit Sahne und Erdbeeren.", "Oui, et avec de la crème et des fraises, s'il vous plaît."),
        ("B", "Gut, ich schreibe es auf: Erdbeertorte für Samstag, zwölf Uhr.", "Bien, je le note : gâteau aux fraises pour samedi, douze heures."),
        ("A", "Meine Frau holt sie am Samstag ab. Ich muss leider arbeiten.", "Ma femme viendra le chercher samedi. Je dois malheureusement travailler."),
        ("B", "Die Torte ist rechtzeitig fertig, das verspreche ich Ihnen. Und da kommen schon Ihre Brezeln!", "Le gâteau sera prêt à temps, je vous le promets. Et voilà déjà vos bretzels !"),
    ]),
    ("Au marché", [
        ("A", "Hi! Sind die Mangos schon reif?", "Salut ! Les mangues sont-elles déjà mûres ?"),
        ("B", "Ja, probieren Sie ein Stück. Die sind süß wie Zucker!", "Oui, goûtez un morceau. Elles sont sucrées comme du sucre !"),
        ("A", "Mmh, wirklich köstlich! Was kostet das Kilo?", "Mmh, vraiment délicieux ! Combien coûte le kilo ?"),
        ("B", "Vier Euro das Kilo, aber heute bekommen Sie drei Kilo für zehn Euro.", "Quatre euros le kilo, mais aujourd'hui vous avez trois kilos pour dix euros."),
        ("A", "Das ist ein guter Preis. Haben Sie auch frischen Ingwer?", "C'est un bon prix. Avez-vous aussi du gingembre frais ?"),
        ("B", "Ja, dort im Korb. Wie viel brauchen Sie?", "Oui, là dans le panier. Combien vous en faut-il ?"),
        ("A", "Nur ein kleines Stück. Heute Abend koche ich Hähnchen mit Ingwer.", "Juste un petit morceau. Ce soir je cuisine du poulet au gingembre."),
        ("B", "Hier, das Stück schenke ich Ihnen. Sie sind heute mein erster Kunde.", "Tenez, je vous offre ce morceau. Vous êtes mon premier client aujourd'hui."),
        ("A", "Das ist aber nett von Ihnen! Dann komme ich nächsten Samstag wieder.", "C'est vraiment gentil de votre part ! Alors je reviendrai samedi prochain."),
        ("B", "Machen Sie das! Dann habe ich frische Papayas für Sie.", "Faites donc ça ! J'aurai alors des papayes fraîches pour vous."),
    ]),
    ("À la pharmacie", [
        ("A", "Ich habe eine Frage: Was hilft gegen Mückenstiche?", "J'ai une question : qu'est-ce qui aide contre les piqûres de moustiques ?"),
        ("B", "Haben Sie viele Stiche? Wo jucken sie am meisten?", "Avez-vous beaucoup de piqûres ? Où est-ce que ça gratte le plus ?"),
        ("A", "An den Armen und an den Beinen. Heute Nacht habe ich kaum geschlafen.", "Aux bras et aux jambes. Cette nuit, j'ai à peine dormi."),
        ("B", "Dann empfehle ich Ihnen diese Salbe. Sie kühlt, und der Juckreiz wird schwächer.", "Alors je vous recommande cette pommade. Elle rafraîchit et les démangeaisons diminuent."),
        ("A", "Muss ich sie auf die ganze Haut auftragen?", "Dois-je l'appliquer sur toute la peau ?"),
        ("B", "Nein, nur auf die Stiche, zweimal am Tag. Und nicht kratzen!", "Non, seulement sur les piqûres, deux fois par jour. Et ne grattez pas !"),
        ("A", "Gibt es auch etwas, das die Mücken fernhält?", "Existe-t-il aussi quelque chose qui éloigne les moustiques ?"),
        ("B", "Ja, dieses Spray. Sprühen Sie es abends auf die Haut.", "Oui, ce spray. Vaporisez-le le soir sur la peau."),
        ("A", "Ich nehme beides. Hat das Spray Nebenwirkungen?", "Je prends les deux. Ce spray a-t-il des effets secondaires ?"),
        ("B", "Keine Sorge. Mit Spray und Salbe schlafen Sie heute Nacht endlich ruhig.", "Pas de souci. Avec le spray et la pommade, vous dormirez enfin tranquillement cette nuit."),
    ]),
    ("Chez le médecin", [
        ("A", "Guten Tag, Herr Weber. Was fehlt Ihnen?", "Bonjour, Monsieur Weber. Qu'est-ce qui ne va pas ?"),
        ("B", "Mein Rücken tut seit Montag sehr weh, Frau Doktor.", "J'ai très mal au dos depuis lundi, docteur."),
        ("A", "Haben Sie etwas Schweres getragen?", "Avez-vous porté quelque chose de lourd ?"),
        ("B", "Ja, ich bin am Wochenende umgezogen und habe viele Kartons getragen.", "Oui, j'ai déménagé ce week-end et j'ai porté beaucoup de cartons."),
        ("A", "Bitte beugen Sie sich nach vorn. Tut das weh?", "Penchez-vous en avant, s'il vous plaît. Est-ce que ça fait mal ?"),
        ("B", "Aua, ja! Genau hier unten links.", "Aïe, oui ! Exactement ici en bas à gauche."),
        ("A", "Es ist nichts gebrochen, aber der Muskel ist verspannt. Ich schreibe Sie eine Woche krank.", "Rien n'est cassé, mais le muscle est contracté. Je vous mets en arrêt maladie pour une semaine."),
        ("B", "Eine Woche? Kann ich nicht trotzdem arbeiten?", "Une semaine ? Ne puis-je pas travailler quand même ?"),
        ("A", "Nein, schonen Sie den Rücken. Danach verschreibe ich Ihnen Krankengymnastik.", "Non, ménagez votre dos. Ensuite je vous prescris de la kinésithérapie."),
        ("B", "Na gut. Dann lasse ich die restlichen Kartons eben noch ein paar Wochen stehen!", "Eh bien, tant pis. Alors je laisse les cartons restants là encore quelques semaines !"),
    ]),
    ("Réserver une chambre d'hôtel", [
        ("A", "Gibt es bei Ihnen über Pfingsten noch ein Familienzimmer?", "Avez-vous encore une chambre familiale pour la Pentecôte ?"),
        ("B", "Moment, ich schaue im Computer nach. Für wie viele Personen?", "Un instant, je regarde sur l'ordinateur. Pour combien de personnes ?"),
        ("A", "Für zwei Erwachsene und ein Kind. Wir bringen auch unseren Hund mit.", "Pour deux adultes et un enfant. Nous amenons aussi notre chien."),
        ("B", "Hunde sind bei uns erlaubt, das kostet zehn Euro extra pro Nacht.", "Les chiens sont acceptés chez nous, cela coûte dix euros de plus par nuit."),
        ("A", "Das ist in Ordnung. Haben Sie auch einen Parkplatz?", "C'est d'accord. Avez-vous aussi un parking ?"),
        ("B", "Ja, hinter dem Haus. Der Parkplatz ist im Preis inbegriffen.", "Oui, derrière la maison. Le parking est compris dans le prix."),
        ("A", "Und was kostet das Familienzimmer insgesamt für drei Nächte?", "Et combien coûte la chambre familiale au total pour trois nuits ?"),
        ("B", "Zweihundertachtzig Euro. Wir brauchen eine Anzahlung von fünfzig Euro.", "Deux cent quatre-vingts euros. Il nous faut un acompte de cinquante euros."),
        ("A", "Kann ich die Reservierung stornieren, wenn jemand von uns krank wird?", "Puis-je annuler la réservation si l'un de nous tombe malade ?"),
        ("B", "Bis zwei Tage vorher ist die Stornierung kostenlos. Wir freuen uns auf Sie und Ihren Hund!", "Jusqu'à deux jours avant, l'annulation est gratuite. Nous nous réjouissons de vous accueillir, vous et votre chien !"),
    ]),
    ("Arrivée à l'hôtel", [
        ("A", "Guten Abend, ich bin Samuel Ndongo. Mein Flug hatte Verspätung. Ist mein Zimmer noch frei?", "Bonsoir, je suis Samuel Ndongo. Mon vol a eu du retard. Ma chambre est-elle encore libre ?"),
        ("B", "Aber natürlich, Herr Ndongo. Sie haben Zimmer 214 im zweiten Stock. Hier ist Ihre Schlüsselkarte.", "Mais bien sûr, Monsieur Ndongo. Vous avez la chambre 214 au deuxième étage. Voici votre carte-clé."),
        ("A", "Wie funktioniert die Karte? Muss ich sie in die Tür stecken?", "Comment fonctionne la carte ? Dois-je l'insérer dans la porte ?"),
        ("B", "Nein, halten Sie sie einfach vor das Schloss, dann leuchtet es grün.", "Non, approchez-la simplement de la serrure, elle s'allume alors en vert."),
        ("A", "Entschuldigung, ich bin's noch einmal. In meinem Zimmer ist es eiskalt.", "Excusez-moi, c'est encore moi. Dans ma chambre il fait un froid glacial."),
        ("B", "Oh, das tut mir leid. Ich gebe Ihnen sofort ein anderes Zimmer.", "Oh, je suis désolé. Je vous donne tout de suite une autre chambre."),
        ("A", "Ist das neue Zimmer ruhig? Ich muss morgen früh fit sein.", "La nouvelle chambre est-elle calme ? Je dois être en forme demain matin."),
        ("B", "Ja, es liegt zum Hof hin, da ist es ganz still. Außerdem bringe ich Ihnen eine zweite Decke.", "Oui, elle donne sur la cour, il y règne un grand calme. De plus, je vous apporte une deuxième couverture."),
        ("A", "Das ist sehr freundlich. Gibt es um diese Uhrzeit noch etwas Warmes zu essen?", "C'est très aimable. Y a-t-il encore quelque chose de chaud à manger à cette heure-ci ?"),
        ("B", "Die Küche ist schon geschlossen, aber ich lasse Ihnen eine Suppe aufs Zimmer bringen. Schlafen Sie gut!", "La cuisine est déjà fermée, mais je vous fais monter une soupe dans la chambre. Dormez bien !"),
    ]),
    ("Départ de l'hôtel", [
        ("A", "Darf ich meinen Koffer noch bis heute Abend hierlassen?", "Puis-je laisser ma valise ici jusqu'à ce soir ?"),
        ("B", "Natürlich, dafür haben wir einen Gepäckraum. Haben Sie schon ausgecheckt?", "Bien sûr, nous avons une consigne pour cela. Avez-vous déjà fait votre check-out ?"),
        ("A", "Ja, die Rechnung ist bezahlt. Aber ich habe mein Ladekabel im Zimmer vergessen!", "Oui, la note est réglée. Mais j'ai oublié mon chargeur dans la chambre !"),
        ("B", "Welche Zimmernummer hatten Sie? Ich rufe das Zimmermädchen an.", "Quel était votre numéro de chambre ? J'appelle la femme de chambre."),
        ("A", "Zimmer 305. Das Kabel steckt neben dem Bett in der Steckdose.", "Chambre 305. Le câble est branché à côté du lit, dans la prise."),
        ("B", "Das Zimmermädchen hat es gefunden. Ich lege es zu Ihrem Gepäck.", "La femme de chambre l'a trouvé. Je le mets avec vos bagages."),
        ("A", "Wunderbar. Mein Zug fährt erst am Abend. Was kann ich hier noch besichtigen?", "Merveilleux. Mon train ne part que ce soir. Que puis-je encore visiter ici ?"),
        ("B", "Gehen Sie zur Burg. Sie liegt nur zehn Minuten entfernt, und der Blick ist toll.", "Allez au château fort. Il n'est qu'à dix minutes d'ici et la vue est superbe."),
        ("A", "Bis wann hat die Burg geöffnet?", "Jusqu'à quand le château est-il ouvert ?"),
        ("B", "Bis siebzehn Uhr. Danach können Sie bei uns noch ein Bier trinken, bevor Ihr Zug fährt.", "Jusqu'à dix-sept heures. Ensuite vous pourrez boire une bière chez nous avant le départ de votre train."),
    ]),
    ("À l'aéroport", [
        ("A", "Haben Sie Flüssigkeiten im Handgepäck? Die müssen in den durchsichtigen Beutel.", "Avez-vous des liquides dans votre bagage à main ? Ils doivent aller dans le sachet transparent."),
        ("B", "Nur eine kleine Flasche Wasser und Zahnpasta.", "Seulement une petite bouteille d'eau et du dentifrice."),
        ("A", "Wasser ist leider nicht erlaubt. Bitte trinken Sie es oder werfen Sie die Flasche weg.", "L'eau n'est malheureusement pas autorisée. Buvez-la ou jetez la bouteille, s'il vous plaît."),
        ("B", "Ach so, das wusste ich nicht. Muss ich auch den Laptop aus der Tasche nehmen?", "Ah bon, je ne le savais pas. Dois-je aussi sortir l'ordinateur portable du sac ?"),
        ("A", "Ja, Laptop und Jacke bitte in die graue Schale. Auch den Gürtel.", "Oui, l'ordinateur et la veste dans le bac gris, s'il vous plaît. Et la ceinture aussi."),
        ("B", "Und die Schuhe? Soll ich sie ausziehen?", "Et les chaussures ? Dois-je les enlever ?"),
        ("A", "Nur wenn der Detektor piept. Gehen Sie jetzt bitte durch den Scanner.", "Seulement si le détecteur sonne. Passez maintenant dans le scanner, s'il vous plaît."),
        ("B", "Er hat gepiept! Was habe ich falsch gemacht?", "Il a sonné ! Qu'ai-je fait de travers ?"),
        ("A", "Haben Sie Münzen in der Hosentasche? Legen Sie sie bitte in die Schale.", "Avez-vous des pièces dans la poche de votre pantalon ? Mettez-les dans le bac, s'il vous plaît."),
        ("B", "Stimmt, zehn Euro in Münzen! Das nächste Mal fliege ich ohne Kleingeld.", "C'est vrai, dix euros en pièces ! La prochaine fois, je voyagerai sans monnaie."),
    ]),
    ("Dans le bus", [
        ("A", "Sagen Sie, fährt die Linie zwölf auch am Sonntag?", "Dites, la ligne douze circule-t-elle aussi le dimanche ?"),
        ("B", "Ja, aber am Wochenende nur alle zwanzig Minuten. Schauen Sie auf den Fahrplan.", "Oui, mais le week-end seulement toutes les vingt minutes. Regardez l'horaire."),
        ("A", "Ich habe nur eine Tageskarte. Gilt sie auch hier im Bus?", "Je n'ai qu'un billet journée. Est-il aussi valable dans ce bus ?"),
        ("B", "Ja, Sie müssen sie nur beim Einsteigen entwerten.", "Oui, il suffit de le valider en montant."),
        ("A", "Wie bitte? Was heißt entwerten?", "Pardon ? Que veut dire « entwerten » ?"),
        ("B", "Sie stecken die Karte in den kleinen Kasten dort. Dann stempelt er das Datum.", "Vous glissez la carte dans la petite boîte là-bas. Elle imprime alors la date."),
        ("A", "Aha, jetzt verstehe ich. Gestern habe ich das vergessen und musste eine Strafe zahlen.", "Ah, maintenant je comprends. Hier je l'ai oublié et j'ai dû payer une amende."),
        ("B", "Autsch! Das waren bestimmt sechzig Euro.", "Aïe ! Ça faisait sûrement soixante euros."),
        ("A", "Ja, genau sechzig Euro! Heute passe ich besser auf.", "Oui, exactement soixante euros ! Aujourd'hui je fais plus attention."),
        ("B", "Dann kann ja nichts mehr schiefgehen. In zehn Minuten sind wir am Ziel.", "Alors plus rien ne peut mal tourner. Dans dix minutes nous serons arrivés."),
    ]),
    ("Dans le métro", [
        ("A", "Mensch, Lena, die U-Bahn ist heute aber voll!", "Mince, Lena, le métro est vraiment plein aujourd'hui !"),
        ("B", "Kein Wunder, im Stadion ist heute ein Konzert. Alle wollen dorthin.", "Pas étonnant, il y a un concert au stade aujourd'hui. Tout le monde veut y aller."),
        ("A", "Müssen wir umsteigen, oder fährt diese Linie direkt?", "Devons-nous changer, ou cette ligne va-t-elle directement ?"),
        ("B", "Wir fahren direkt bis zur Endstation. Danach laufen wir noch zehn Minuten.", "Nous allons directement jusqu'au terminus. Ensuite nous marchons encore dix minutes."),
        ("A", "Hast du die Eintrittskarten im Handy, oder hast du sie ausgedruckt?", "Les billets d'entrée sont-ils dans ton téléphone, ou les as-tu imprimés ?"),
        ("B", "Im Handy. Aber mein Akku ist fast leer!", "Dans mon téléphone. Mais ma batterie est presque vide !"),
        ("A", "Ich habe eine Powerbank im Rucksack. Die kannst du benutzen.", "J'ai une batterie externe dans mon sac à dos. Tu peux l'utiliser."),
        ("B", "Du rettest mich! Hör mal, die Durchsage: Wegen einer Störung hält die Bahn kurz.", "Tu me sauves ! Écoute l'annonce : à cause d'un incident, la rame s'arrête brièvement."),
        ("A", "Hoffentlich dauert das nicht lange. Das Konzert beginnt um acht.", "J'espère que ça ne durera pas longtemps. Le concert commence à huit heures."),
        ("B", "Keine Angst, wir sind früh dran. Nach dem Konzert nehmen wir ein Taxi, versprochen!", "N'aie pas peur, nous sommes en avance. Après le concert nous prendrons un taxi, promis !"),
    ]),
    ("En taxi", [
        ("A", "Servus! Zum Messegelände, bitte, Eingang Nord.", "Salut ! Au parc des expositions, s'il vous plaît, entrée nord."),
        ("B", "Alles klar. Fahren Sie zur Messe? Heute ist dort sicher viel los.", "Entendu. Vous allez au salon ? Il y aura sûrement beaucoup de monde aujourd'hui."),
        ("A", "Ja, ich habe dort um neun Uhr einen Termin. Schaffen wir das?", "Oui, j'ai rendez-vous là-bas à neuf heures. Y arriverons-nous ?"),
        ("B", "Normalerweise ja, aber auf der Hauptstraße ist eine Baustelle. Ich nehme einen Umweg.", "Normalement oui, mais il y a un chantier sur la rue principale. Je prends un détour."),
        ("A", "Wird der Umweg viel teurer?", "Le détour sera-t-il beaucoup plus cher ?"),
        ("B", "Nein, der Taxameter läuft nach Zeit und Strecke. Es kostet vielleicht zwei Euro mehr.", "Non, le taximètre compte selon le temps et la distance. Cela coûtera peut-être deux euros de plus."),
        ("A", "Das ist in Ordnung. Wie viele Minuten sind es noch?", "C'est d'accord. Combien de minutes reste-t-il ?"),
        ("B", "Ungefähr zwölf. Sehen Sie, jetzt ist die Straße wieder frei.", "Environ douze. Voyez, la route est de nouveau dégagée."),
        ("A", "Prima, dann bin ich sogar zu früh. Kann ich eine Quittung bekommen? Mein Chef bezahlt die Fahrt.", "Super, alors je serai même en avance. Puis-je avoir un reçu ? Mon patron paie la course."),
        ("B", "Natürlich, hier ist sie. Und viel Erfolg auf der Messe, verkaufen Sie viel!", "Bien sûr, la voici. Et bon succès au salon, vendez beaucoup !"),
    ]),
    ("Demander son chemin", [
        ("A", "Entschuldigen Sie, ich habe mich verlaufen. Kennen Sie das Stadtmuseum?", "Excusez-moi, je me suis perdu. Connaissez-vous le musée municipal ?"),
        ("B", "Aber ja! Sie sind schon ganz nah. Gehen Sie bis zur Ampel.", "Mais oui ! Vous en êtes tout près. Allez jusqu'au feu."),
        ("A", "Bis zur Ampel dort vorn? Und dann links oder rechts?", "Jusqu'au feu là-devant ? Et ensuite à gauche ou à droite ?"),
        ("B", "Dort biegen Sie links ab und gehen über die Brücke.", "Là vous tournez à gauche et traversez le pont."),
        ("A", "Über die Brücke ... Und danach?", "Sur le pont... Et après ?"),
        ("B", "Danach sehen Sie links einen großen Platz mit einem Brunnen.", "Ensuite vous voyez à gauche une grande place avec une fontaine."),
        ("A", "Ist das Museum direkt am Platz?", "Le musée est-il directement sur la place ?"),
        ("B", "Ja, es liegt dem Brunnen gegenüber. Das Gebäude ist grau und hat rote Fenster.", "Oui, il se trouve en face de la fontaine. Le bâtiment est gris et a des fenêtres rouges."),
        ("A", "Super, das finde ich! Wie weit ist es ungefähr?", "Super, je le trouverai ! À quelle distance est-ce environ ?"),
        ("B", "Nur etwa zehn Minuten. Sie können es wirklich nicht verfehlen.", "Seulement dix minutes environ. Vous ne pouvez vraiment pas le rater."),
    ]),
    ("Se présenter", [
        ("A", "Hi, ich bin Fatou. Ist hier noch ein Platz frei?", "Salut, je suis Fatou. Y a-t-il encore une place libre ici ?"),
        ("B", "Klar, setz dich! Ich bin Paul. Bist du zum ersten Mal beim Sprachcafé?", "Bien sûr, assieds-toi ! Je suis Paul. Est-ce ta première fois au café des langues ?"),
        ("A", "Ja, zum ersten Mal. Ich komme aus Yaoundé und lerne seit drei Monaten Deutsch.", "Oui, la première fois. Je viens de Yaoundé et j'apprends l'allemand depuis trois mois."),
        ("B", "Dein Deutsch ist schon sehr gut! Ich lerne Französisch, deshalb können wir beide üben.", "Ton allemand est déjà très bon ! J'apprends le français, donc nous pouvons tous les deux nous entraîner."),
        ("A", "Super, dann üben wir zusammen! Was machst du in deiner Freizeit, Paul?", "Super, alors nous nous entraînons ensemble ! Que fais-tu pendant ton temps libre, Paul ?"),
        ("B", "Ich spiele Gitarre und fahre gern Rad. Und du?", "Je joue de la guitare et j'aime faire du vélo. Et toi ?"),
        ("A", "Ich tanze gern und koche. Mein Lieblingsessen ist Ndolé.", "J'aime danser et cuisiner. Mon plat préféré est le ndolé."),
        ("B", "Ndolé? Das kenne ich nicht. Was ist das?", "Du ndolé ? Je ne connais pas. Qu'est-ce que c'est ?"),
        ("A", "Ein Gericht mit Bitterblättern, Erdnüssen und Fisch. Sehr lecker!", "Un plat avec des feuilles amères, des arachides et du poisson. Très bon !"),
        ("B", "Das klingt toll! Hast du Lust, es mir nach dem Kurs einmal zu kochen?", "Ça a l'air génial ! As-tu envie de me le cuisiner un jour après le cours ?"),
    ]),
    ("Rencontrer un voisin", [
        ("A", "Ach, Sie sind der neue Nachbar von nebenan! Ich bin Frau Hoffmann.", "Ah, vous êtes le nouveau voisin d'à côté ! Je suis Madame Hoffmann."),
        ("B", "Freut mich, Frau Hoffmann. Ich heiße Ibrahim und bin gestern eingezogen.", "Enchanté, Madame Hoffmann. Je m'appelle Ibrahim et j'ai emménagé hier."),
        ("A", "Dann erkläre ich Ihnen kurz die Hausordnung. Der Müll wird bei uns getrennt.", "Alors je vous explique brièvement le règlement de l'immeuble. Chez nous, les déchets sont triés."),
        ("B", "Getrennt? Wie funktioniert das genau?", "Triés ? Comment ça marche exactement ?"),
        ("A", "Papier in die blaue Tonne, Plastik in die gelbe und Essensreste in die braune.", "Le papier dans la poubelle bleue, le plastique dans la jaune et les restes de nourriture dans la marron."),
        ("B", "Und wo stehen die Mülltonnen?", "Et où se trouvent les poubelles ?"),
        ("A", "Im Hof, hinter dem Haus. Die Waschküche ist im Keller, den Schlüssel bekommen Sie vom Hausmeister.", "Dans la cour, derrière l'immeuble. La buanderie est à la cave, vous obtenez la clé auprès du concierge."),
        ("B", "Gibt es Ruhezeiten? Ich möchte Sie nicht stören.", "Y a-t-il des heures de silence ? Je ne veux pas vous déranger."),
        ("A", "Ja, mittags von zwölf bis drei und abends nach zehn Uhr soll es leise sein.", "Oui, à midi de douze à trois heures et le soir après dix heures, il faut être silencieux."),
        ("B", "Verstanden, ich merke es mir. Nächste Woche lade ich Sie zur Einweihung auf ein Stück Kuchen ein.", "Compris, je m'en souviendrai. La semaine prochaine je vous invite à pendre la crémaillère autour d'une part de gâteau."),
    ]),
    ("Au téléphone : un rendez-vous", [
        ("A", "Zahnarztpraxis Dr. Braun, mein Name ist Keller. Wie kann ich helfen?", "Cabinet dentaire du docteur Braun, je m'appelle Keller. Comment puis-je vous aider ?"),
        ("B", "Guten Tag, ich möchte einen Termin zur Kontrolle ausmachen.", "Bonjour, je voudrais prendre rendez-vous pour un contrôle."),
        ("A", "Waren Sie schon einmal bei uns?", "Êtes-vous déjà venu chez nous ?"),
        ("B", "Nein, ich bin neu hier und habe seit einer Woche Zahnschmerzen.", "Non, je suis nouveau ici et j'ai mal aux dents depuis une semaine."),
        ("A", "Dann kommen Sie am besten morgen. Um 8:15 Uhr oder um 14 Uhr?", "Alors venez de préférence demain. À 8h15 ou à 14 heures ?"),
        ("B", "Um 14 Uhr passt besser. Morgens muss ich arbeiten.", "14 heures me convient mieux. Le matin je dois travailler."),
        ("A", "Gut. Wie ist Ihr Nachname? Bitte buchstabieren Sie ihn.", "Bien. Quel est votre nom de famille ? Épelez-le, s'il vous plaît."),
        ("B", "Ndiaye: N wie Nordpol, D wie Dora, I wie Ida, A wie Anton, Y wie Ypsilon, E wie Emil.", "Ndiaye : N comme Nordpol, D comme Dora, I comme Ida, A comme Anton, Y comme Ypsilon, E comme Emil (alphabet d'épellation allemand)."),
        ("A", "Bringen Sie bitte Ihre Krankenkassenkarte mit, und kommen Sie zehn Minuten früher.", "Apportez votre carte d'assurance maladie, s'il vous plaît, et venez dix minutes plus tôt."),
        ("B", "Mache ich. Hoffentlich muss der Zahn nicht raus!", "Je le ferai. J'espère qu'il ne faudra pas arracher la dent !"),
    ]),
    ("Au téléphone : en retard", [
        ("A", "Schmidt, guten Morgen.", "Schmidt, bonjour."),
        ("B", "Hier ist Amadou, Frau Schmidt. Mein Zug hat Verspätung, ich komme später.", "C'est Amadou, Madame Schmidt. Mon train a du retard, j'arriverai plus tard."),
        ("A", "Wie viel später denn? Um neun Uhr haben wir den Kundentermin.", "Combien de retard exactement ? À neuf heures nous avons le rendez-vous avec le client."),
        ("B", "Wahrscheinlich eine Dreiviertelstunde. Wir stehen schon seit zwanzig Minuten auf freier Strecke.", "Probablement trois quarts d'heure. Nous sommes arrêtés en pleine voie depuis vingt minutes."),
        ("A", "Hm, das ist schwierig. Haben Sie die Unterlagen für den Kunden dabei?", "Hm, c'est compliqué. Avez-vous les documents pour le client avec vous ?"),
        ("B", "Ja, sie sind in meinem Rucksack. Ich kann sie aber auch per E-Mail schicken.", "Oui, ils sont dans mon sac à dos. Mais je peux aussi les envoyer par e-mail."),
        ("A", "Schicken Sie sie mir bitte sofort. Dann übernehme ich die Präsentation.", "Envoyez-les-moi tout de suite, s'il vous plaît. Alors je me charge de la présentation."),
        ("B", "Mach ich sofort. In zwei Minuten haben Sie die Datei im Postfach.", "Je le fais tout de suite. Dans deux minutes vous aurez le fichier dans votre boîte mail."),
        ("A", "Gut. Und fahren Sie in Zukunft bitte einen Zug früher.", "Bien. Et à l'avenir prenez un train plus tôt, s'il vous plaît."),
        ("B", "Das verspreche ich Ihnen. Beim nächsten Mal bin ich eine Stunde früher da!", "Je vous le promets. La prochaine fois je serai là une heure plus tôt !"),
    ]),
    ("À la banque", [
        ("A", "Wie kann ich Geld an meine Mutter nach Kamerun überweisen?", "Comment puis-je envoyer de l'argent à ma mère au Cameroun ?"),
        ("B", "Das geht per Auslandsüberweisung. Haben Sie die Kontodaten Ihrer Mutter?", "Cela se fait par virement international. Avez-vous les coordonnées bancaires de votre mère ?"),
        ("A", "Ich habe nur den Namen und die Kontonummer, aber keine IBAN.", "J'ai seulement le nom et le numéro de compte, mais pas d'IBAN."),
        ("B", "Ohne IBAN und BIC geht es leider nicht. Können Sie Ihre Mutter kurz anrufen?", "Sans IBAN et BIC, ce n'est malheureusement pas possible. Pouvez-vous appeler brièvement votre mère ?"),
        ("A", "Moment ... Sie schickt mir die Nummern per Nachricht. Hier sind sie.", "Un instant... Elle m'envoie les numéros par message. Les voici."),
        ("B", "Sehr gut. Wie viel möchten Sie überweisen?", "Très bien. Combien voulez-vous virer ?"),
        ("A", "Zweihundert Euro. Was kostet das an Gebühren?", "Deux cents euros. Combien cela coûte-t-il en frais ?"),
        ("B", "Die Gebühr beträgt fünfzehn Euro. Den Wechselkurs sehen Sie auf diesem Zettel.", "Les frais s'élèvent à quinze euros. Vous voyez le taux de change sur ce papier."),
        ("A", "Wann kommt das Geld in Kamerun an?", "Quand l'argent arrive-t-il au Cameroun ?"),
        ("B", "In der Regel nach zwei bis drei Werktagen, also spätestens am Donnerstag.", "En règle générale après deux à trois jours ouvrables, donc au plus tard jeudi."),
    ]),
    ("À la poste", [
        ("A", "Eine Bewerbung per Einschreiben, bitte. Wie funktioniert das?", "Une candidature en recommandé, s'il vous plaît. Comment ça marche ?"),
        ("B", "Dann brauche ich den Brief. Ist er schon in einem Umschlag?", "Alors il me faut la lettre. Est-elle déjà dans une enveloppe ?"),
        ("A", "Ja, hier. Wie muss ich die Adresse schreiben?", "Oui, voici. Comment dois-je écrire l'adresse ?"),
        ("B", "Links oben steht der Absender, rechts unten der Empfänger mit der Postleitzahl.", "En haut à gauche, l'expéditeur, en bas à droite, le destinataire avec le code postal."),
        ("A", "Die Firma sitzt in Leipzig. Die Postleitzahl ist null-vier-eins-null-neun.", "L'entreprise est à Leipzig. Le code postal est zéro-quatre-un-zéro-neuf."),
        ("B", "Gut. Möchten Sie einen Rückschein? Dann bekommen Sie eine Bestätigung, dass der Brief angekommen ist.", "Bien. Voulez-vous un accusé de réception ? Vous aurez ainsi la confirmation que la lettre est arrivée."),
        ("A", "Ja, bitte. Was kostet das alles zusammen?", "Oui, s'il vous plaît. Combien cela coûte-t-il en tout ?"),
        ("B", "Das Einschreiben kostet vier Euro, der Rückschein noch einmal einen Euro fünfzig extra.", "Le recommandé coûte quatre euros, l'accusé de réception un euro cinquante de plus."),
        ("A", "Bis wann ist der Brief in Leipzig? Die Frist endet am Freitag.", "Quand la lettre sera-t-elle à Leipzig ? Le délai se termine vendredi."),
        ("B", "Morgen oder übermorgen. Dann drücke ich Ihnen die Daumen für die Stelle!", "Demain ou après-demain. Alors je croise les doigts pour vous pour ce poste !"),
    ]),
    ("Au magasin de vêtements", [
        ("A", "Schauen Sie, diesen Pullover habe ich gestern gekauft, aber er ist zu eng.", "Regardez, j'ai acheté ce pull hier, mais il est trop serré."),
        ("B", "Haben Sie den Kassenzettel noch? Dann können Sie ihn umtauschen.", "Avez-vous encore le ticket de caisse ? Alors vous pouvez l'échanger."),
        ("A", "Ja, hier ist er. Gibt es den Pullover auch eine Größe größer?", "Oui, le voici. Y a-t-il ce pull aussi en une taille au-dessus ?"),
        ("B", "Ich sehe nach. In Grau haben wir Größe L, in Blau leider nicht mehr.", "Je regarde. En gris nous avons la taille L, en bleu malheureusement plus."),
        ("A", "Grau ist mir zu langweilig. Haben Sie ihn vielleicht in Grün?", "Le gris est trop ennuyeux pour moi. L'avez-vous peut-être en vert ?"),
        ("B", "Grün haben wir nur noch in M. Möchten Sie lieber einen Gutschein?", "Le vert, nous ne l'avons plus qu'en M. Préférez-vous un bon d'achat ?"),
        ("A", "Wofür gilt der Gutschein?", "Pour quoi ce bon est-il valable ?"),
        ("B", "Sie können ihn ein Jahr lang im ganzen Geschäft benutzen, auch für Hosen oder Schuhe.", "Vous pouvez l'utiliser pendant un an dans tout le magasin, aussi pour des pantalons ou des chaussures."),
        ("A", "Dann nehme ich den Gutschein. Die Schuhe dort sind sowieso viel schöner als der Pullover.", "Alors je prends le bon. Ces chaussures là-bas sont de toute façon bien plus belles que le pull."),
        ("B", "Probieren Sie die Schuhe aber diesmal vor dem Kauf an!", "Mais essayez les chaussures avant de les acheter, cette fois !"),
    ]),
    ("Au magasin de téléphones", [
        ("A", "Hallo, ich brauche eine deutsche SIM-Karte. Welche Tarife haben Sie?", "Bonjour, il me faut une carte SIM allemande. Quels forfaits avez-vous ?"),
        ("B", "Möchten Sie einen Vertrag oder eine Prepaid-Karte?", "Voulez-vous un contrat ou une carte prépayée ?"),
        ("A", "Ich bleibe nur sechs Monate hier. Was ist besser?", "Je ne reste ici que six mois. Qu'est-ce qui est mieux ?"),
        ("B", "Dann empfehle ich Prepaid. Da gibt es keinen Vertrag, und Sie können jederzeit wechseln.", "Alors je recommande la prépayée. Il n'y a pas de contrat et vous pouvez changer à tout moment."),
        ("A", "Wie viel Datenvolumen bekomme ich?", "Combien de données mobiles ai-je ?"),
        ("B", "Zehn Gigabyte für fünfzehn Euro im Monat. Telefonieren in Deutschland ist inklusive.", "Dix gigaoctets pour quinze euros par mois. Les appels en Allemagne sont inclus."),
        ("A", "Ich telefoniere viel mit meiner Familie in Kamerun. Geht das auch?", "J'appelle beaucoup ma famille au Cameroun. Est-ce possible aussi ?"),
        ("B", "Das kostet extra. Aber mit WhatsApp telefonieren Sie über das Datenvolumen.", "Cela coûte en plus. Mais avec WhatsApp vous appelez avec vos données mobiles."),
        ("A", "Ach so, das ist praktisch. Wie lade ich das Guthaben auf?", "Ah bon, c'est pratique. Comment recharger mon crédit ?"),
        ("B", "Ganz einfach: im Supermarkt an der Kasse oder per App. Dann kann Ihre Familie Sie bald anrufen.", "Très simple : au supermarché à la caisse ou par appli. Alors votre famille pourra bientôt vous appeler."),
    ]),
    ("À la bibliothèque", [
        ("A", "Leider sind meine Bücher seit einer Woche überfällig. Was muss ich jetzt tun?", "Malheureusement mes livres sont en retard depuis une semaine. Que dois-je faire maintenant ?"),
        ("B", "Das ist nicht schlimm. Die Mahngebühr beträgt zehn Cent pro Tag und Buch.", "Ce n'est pas grave. La pénalité de retard est de dix centimes par jour et par livre."),
        ("A", "Ich habe drei Bücher. Wie viel muss ich bezahlen?", "J'ai trois livres. Combien dois-je payer ?"),
        ("B", "Drei Bücher, sieben Tage: Das macht zwei Euro zehn.", "Trois livres, sept jours : cela fait deux euros dix."),
        ("A", "Hier, bitte. Kann ich ein Buch noch einmal verlängern? Ich bin nicht fertig.", "Tenez. Puis-je encore renouveler un livre ? Je n'ai pas fini."),
        ("B", "Ja, einmal. Das geht auch online mit Ihrer Kundennummer.", "Oui, une fois. Cela se fait aussi en ligne avec votre numéro de client."),
        ("A", "Gut. Und gibt es hier einen ruhigen Platz zum Lernen?", "Bien. Et y a-t-il ici un endroit calme pour étudier ?"),
        ("B", "Im Lesesaal im ersten Stock. Dort darf man nicht telefonieren und nicht essen.", "Dans la salle de lecture au premier étage. On n'y a le droit ni de téléphoner ni de manger."),
        ("A", "Ich muss auch ein paar Seiten kopieren. Gibt es einen Kopierer?", "Je dois aussi photocopier quelques pages. Y a-t-il une photocopieuse ?"),
        ("B", "Ja, neben dem Eingang. Aber bitte bringen Sie die Bücher nächstes Mal pünktlich zurück!", "Oui, à côté de l'entrée. Mais rapportez les livres à temps la prochaine fois, s'il vous plaît !"),
    ]),
    ("Au cours d'allemand", [
        ("A", "Moin! Hast du die Hausaufgabe schon gemacht?", "Salut ! As-tu déjà fait les devoirs ?"),
        ("B", "Nein, die Artikel machen mich verrückt. Warum heißt es der Tisch, aber die Lampe?", "Non, les articles me rendent fou. Pourquoi dit-on « der Tisch » mais « die Lampe » ?"),
        ("A", "Dafür gibt es keine feste Regel. Du musst jedes Wort mit dem Artikel lernen.", "Il n'y a pas de règle fixe pour ça. Il faut apprendre chaque mot avec son article."),
        ("B", "Das ist so anstrengend! Wie lernst du die Wörter?", "C'est tellement fatigant ! Comment apprends-tu les mots ?"),
        ("A", "Ich klebe kleine Zettel an alle Dinge in meiner Wohnung.", "Je colle de petits papiers sur toutes les choses de mon appartement."),
        ("B", "Die Idee ist gut! Dann sehe ich die Artikel jeden Tag.", "Bonne idée ! Alors je vois les articles tous les jours."),
        ("A", "Genau. Und vor der Prüfung nächste Woche fragen wir uns gegenseitig ab.", "Exactement. Et avant l'examen de la semaine prochaine, nous nous interrogeons mutuellement."),
        ("B", "Ich habe Angst vor dem mündlichen Teil.", "J'ai peur de l'épreuve orale."),
        ("A", "Du sprichst doch schon gut! Du musst nur keine Angst vor Fehlern haben.", "Mais tu parles déjà bien ! Il ne faut juste pas avoir peur des erreurs."),
        ("B", "Dann lernen wir ab heute jeden Abend zusammen. Einverstanden?", "Alors nous apprenons ensemble tous les soirs à partir d'aujourd'hui. D'accord ?"),
    ]),
    ("À l'université", [
        ("A", "Hast du kurz Zeit? Ich verstehe meinen Stundenplan nicht.", "As-tu un instant ? Je ne comprends pas mon emploi du temps."),
        ("B", "Klar. Zeig mal. Hier steht die Vorlesung, das ist der große Hörsaal.", "Bien sûr. Montre. Ici c'est le cours magistral, dans le grand amphithéâtre."),
        ("A", "Und was ist ein Seminar? Ist das etwas anderes?", "Et qu'est-ce qu'un séminaire ? Est-ce différent ?"),
        ("B", "Ja, im Seminar sind wir weniger Leute, und wir diskutieren. Du musst dort ein Referat halten.", "Oui, au séminaire nous sommes moins nombreux et nous discutons. Tu dois y faire un exposé."),
        ("A", "Ein Referat? Ich muss vor allen sprechen? Das ist schwierig für mich!", "Un exposé ? Je dois parler devant tout le monde ? C'est difficile pour moi !"),
        ("B", "Keine Sorge, das macht jeder einmal im Semester. Mit Notizen geht es gut.", "Pas de souci, tout le monde le fait une fois par semestre. Avec des notes, ça se passe bien."),
        ("A", "Wo bekomme ich meinen Studentenausweis?", "Où puis-je obtenir ma carte d'étudiant ?"),
        ("B", "Im Sekretariat, Zimmer 12. Mit dem Ausweis isst du auch billiger in der Mensa.", "Au secrétariat, salle 12. Avec la carte, tu manges aussi moins cher au restaurant universitaire."),
        ("A", "Sehr gut! Gibt es dort auch vegetarisches Essen?", "Très bien ! Y a-t-il aussi des repas végétariens là-bas ?"),
        ("B", "Klar! Treffen wir uns um halb eins vor der Mensa? Dann zeige ich es dir.", "Bien sûr ! On se retrouve à midi et demi devant le restaurant universitaire ? Je te le montrerai."),
    ]),
    ("Un entretien d'embauche", [
        ("A", "Guten Tag, Herr Okafor. Schön, dass Sie gekommen sind. Bitte setzen Sie sich.", "Bonjour, Monsieur Okafor. Je suis contente que vous soyez venu. Asseyez-vous, je vous prie."),
        ("B", "Guten Tag, Frau Lange. Ich freue mich über die Einladung.", "Bonjour, Madame Lange. Je suis heureux de cette invitation."),
        ("A", "Wo haben Sie bisher gearbeitet?", "Où avez-vous travaillé jusqu'à présent ?"),
        ("B", "Ich habe drei Jahre in einem Hotel in Douala gearbeitet, an der Rezeption.", "J'ai travaillé trois ans dans un hôtel à Douala, à la réception."),
        ("A", "Was waren dort Ihre Aufgaben?", "Quelles étaient vos tâches là-bas ?"),
        ("B", "Ich habe Gäste begrüßt, Zimmer gebucht und Beschwerden bearbeitet.", "J'ai accueilli les clients, réservé des chambres et traité les réclamations."),
        ("A", "Warum möchten Sie jetzt bei uns arbeiten?", "Pourquoi voulez-vous maintenant travailler chez nous ?"),
        ("B", "Weil ich in Deutschland neue Erfahrungen sammeln und mein Deutsch verbessern möchte.", "Parce que je veux acquérir de nouvelles expériences en Allemagne et améliorer mon allemand."),
        ("A", "Die Probezeit dauert sechs Monate, und das Gehalt liegt bei zweitausend Euro brutto.", "La période d'essai dure six mois et le salaire est de deux mille euros brut."),
        ("B", "Das klingt gut. Ich warte gespannt auf Ihren Anruf.", "Cela me convient. J'attends votre appel avec impatience."),
    ]),
    ("Au bureau", [
        ("A", "Willkommen im Team, Herr Diallo! Das hier ist Ihr Schreibtisch.", "Bienvenue dans l'équipe, Monsieur Diallo ! Voici votre bureau."),
        ("B", "Vielen Dank, Frau Klein. Der Platz am Fenster gefällt mir sehr.", "Merci beaucoup, Madame Klein. La place près de la fenêtre me plaît beaucoup."),
        ("A", "Hier ist Ihre Zugangskarte. Damit öffnen Sie die Haustür und das Büro.", "Voici votre badge d'accès. Avec lui vous ouvrez la porte d'entrée et le bureau."),
        ("B", "Und wie bekomme ich meinen Computer-Zugang?", "Et comment obtiens-je mon accès à l'ordinateur ?"),
        ("A", "Die IT schickt Ihnen heute die Daten per E-Mail. Übrigens: Hier duzen wir uns alle.", "Le service informatique vous envoie vos identifiants par e-mail aujourd'hui. D'ailleurs, ici nous nous tutoyons tous."),
        ("B", "Gern. Dann bin ich Moussa. Wann ist die Mittagspause?", "Volontiers. Alors je suis Moussa. Quand est la pause de midi ?"),
        ("A", "Von zwölf bis eins. Ich bin Sabine. Wir essen meistens in der Kantine.", "De midi à une heure. Je suis Sabine. Nous mangeons le plus souvent à la cantine."),
        ("B", "Gibt es dort auch Essen ohne Schweinefleisch? Ich esse kein Schweinefleisch.", "Y a-t-il aussi des repas sans porc là-bas ? Je ne mange pas de porc."),
        ("A", "Ja, jeden Tag gibt es ein Gericht ohne Schwein und ein vegetarisches.", "Oui, chaque jour il y a un plat sans porc et un végétarien."),
        ("B", "Das ist super. Dann komme ich heute gern mit euch in die Kantine.", "C'est super. Alors je viens volontiers avec vous à la cantine aujourd'hui."),
    ]),
    ("Visiter un appartement", [
        ("A", "Darf ich beim Rundgang Fotos machen? Ich möchte sie meiner Frau schicken.", "Puis-je prendre des photos pendant la visite ? Je voudrais les envoyer à ma femme."),
        ("B", "Aber sicher. Das hier ist die Einbauküche. Herd und Kühlschrank sind im Preis dabei.", "Bien sûr. Voici la cuisine équipée. La cuisinière et le réfrigérateur sont compris dans le prix."),
        ("A", "Das ist praktisch. Wie wird die Wohnung geheizt?", "C'est pratique. Comment l'appartement est-il chauffé ?"),
        ("B", "Mit einer Zentralheizung. Das Warmwasser ist inklusive.", "Avec un chauffage central. L'eau chaude est incluse."),
        ("A", "Dürfen wir ein Haustier haben? Wir haben eine kleine Katze.", "Avons-nous le droit d'avoir un animal ? Nous avons une petite chatte."),
        ("B", "Katzen sind kein Problem.", "Les chats ne posent pas de problème."),
        ("A", "Gibt es einen Kellerraum und einen Platz für unsere Fahrräder?", "Y a-t-il une cave et un endroit pour nos vélos ?"),
        ("B", "Ja, jede Wohnung hat einen Kellerraum, und die Fahrräder stehen im Hof unter dem Dach.", "Oui, chaque logement a une cave, et les vélos sont rangés dans la cour sous un auvent."),
        ("A", "Wie hoch ist die Kaution?", "À combien s'élève la caution ?"),
        ("B", "Drei Monatsmieten, also eintausendachthundert Euro. Soll ich Ihnen den Mietvertrag per E-Mail schicken?", "Trois mois de loyer, soit mille huit cents euros. Dois-je vous envoyer le contrat de location par e-mail ?"),
    ]),
    ("Une fête", [
        ("A", "Schön dich zu sehen! Komm rein, die Party hat schon angefangen.", "Content de te voir ! Entre, la fête a déjà commencé."),
        ("B", "Entschuldige die Verspätung. Ich habe einen Kuchen mitgebracht.", "Excuse mon retard. J'ai apporté un gâteau."),
        ("A", "Oh, super! Stell ihn auf den Tisch in der Küche. Möchtest du was zu trinken?", "Oh, super ! Pose-le sur la table de la cuisine. Veux-tu boire quelque chose ?"),
        ("B", "Hast du Limonade? Ich muss später noch fahren.", "As-tu de la limonade ? Je dois encore conduire plus tard."),
        ("A", "Klar, im Kühlschrank. Und nimm dir ruhig Chips, die sind ganz frisch.", "Bien sûr, au frigo. Et sers-toi des chips, ils sont tout frais."),
        ("B", "Wer sind die vielen Leute? Ich kenne fast niemanden.", "Qui sont tous ces gens ? Je ne connais presque personne."),
        ("A", "Das sind meine Kollegen und ein paar Nachbarn. Ich stelle dich gleich vor.", "Ce sont mes collègues et quelques voisins. Je te présente tout de suite."),
        ("B", "Die Musik ist ziemlich laut. Beschweren sich die Nachbarn nicht?", "La musique est assez forte. Les voisins ne se plaignent-ils pas ?"),
        ("A", "Nein, sie sind ja selbst da! Hör mal, jetzt läuft dein Lieblingslied.", "Non, ils sont là eux-mêmes ! Écoute, voilà ta chanson préférée."),
        ("B", "Dann trinken wir auf die Nachbarn: Prost! Und jetzt tanzen wir!", "Alors buvons aux voisins : santé ! Et maintenant, dansons !"),
    ]),
    ("Un anniversaire", [
        ("A", "Psst! Nächsten Freitag hat Lena Geburtstag. Wir machen eine Überraschung.", "Chut ! Vendredi prochain, c'est l'anniversaire de Lena. Nous préparons une surprise."),
        ("B", "Gute Idee! Wo werden wir feiern?", "Bonne idée ! Où allons-nous fêter ça ?"),
        ("A", "Bei mir zu Hause. Lena wird denken, dass wir nur zusammen essen gehen.", "Chez moi. Lena va penser que nous allons seulement dîner ensemble."),
        ("B", "Und wer backt die Torte?", "Et qui fait le gâteau ?"),
        ("A", "Ich backe sie selbst, eine Schokoladentorte mit fünfundzwanzig Kerzen.", "Je le fais moi-même, un gâteau au chocolat avec vingt-cinq bougies."),
        ("B", "Dann bringe ich die Getränke und die Musik mit.", "Alors j'apporte les boissons et la musique."),
        ("A", "Hast du schon ein Geschenk für sie?", "As-tu déjà un cadeau pour elle ?"),
        ("B", "Ja, einen roten Schal. Sie friert im Winter immer.", "Oui, une écharpe rouge. Elle a toujours froid en hiver."),
        ("A", "Perfekt. Wir laden auch ihre Schwester ein. Aber niemand darf Lena etwas verraten!", "Parfait. Nous invitons aussi sa sœur. Mais personne ne doit rien révéler à Lena !"),
        ("B", "Abgemacht, ich sage kein Wort. Mein Mund bleibt zu!", "Entendu, je ne dis pas un mot. Ma bouche reste fermée !"),
    ]),
    ("Une invitation à dîner", [
        ("A", "Haben Sie am Samstag schon etwas vor, Herr Weber?", "Avez-vous déjà quelque chose de prévu samedi, Monsieur Weber ?"),
        ("B", "Am Samstag? Nein, bisher noch nicht. Warum fragen Sie?", "Samedi ? Non, pas encore. Pourquoi demandez-vous ?"),
        ("A", "Meine Frau und ich möchten Sie und Ihre Frau zum Abendessen einladen.", "Ma femme et moi aimerions vous inviter, vous et votre épouse, à dîner."),
        ("B", "Das ist sehr freundlich! Um wie viel Uhr sollen wir kommen?", "C'est très aimable ! À quelle heure devons-nous venir ?"),
        ("A", "Kommen Sie bitte um halb acht, dann essen wir um acht.", "Venez à dix-neuf heures trente, s'il vous plaît, nous mangerons à vingt heures."),
        ("B", "Meine Frau hat leider eine Erdnussallergie. Ist das ein Problem?", "Ma femme a malheureusement une allergie aux arachides. Est-ce un problème ?"),
        ("A", "Kein Problem, ich koche ohne Erdnüsse. Mögen Sie Fisch?", "Pas de problème, je cuisine sans arachides. Aimez-vous le poisson ?"),
        ("B", "Ja, sehr gern, besonders gegrillten Fisch.", "Oui, beaucoup, surtout le poisson grillé."),
        ("A", "Perfekt, dann gibt es Fisch mit Kartoffeln und Salat. Zum Nachtisch gibt es Obst.", "Parfait, alors il y aura du poisson avec des pommes de terre et de la salade. En dessert, des fruits."),
        ("B", "Wunderbar. Wir bringen Blumen und eine Flasche Saft mit. Bis Samstag!", "Merveilleux. Nous apportons des fleurs et une bouteille de jus. À samedi !"),
    ]),
    ("Au cinéma", [
        ("A", "Gibt es den neuen Film auch im Original mit Untertiteln?", "Le nouveau film existe-t-il aussi en version originale sous-titrée ?"),
        ("B", "Ja, aber nur in der Spätvorstellung um zweiundzwanzig Uhr fünfzehn.", "Oui, mais seulement à la séance tardive de vingt-deux heures quinze."),
        ("A", "Das ist ein bisschen spät. Läuft er auch am Nachmittag auf Deutsch?", "C'est un peu tard. Passe-t-il aussi l'après-midi en allemand ?"),
        ("B", "Ja, um sechzehn Uhr, aber dann ist er synchronisiert.", "Oui, à seize heures, mais il est alors doublé."),
        ("A", "Ich verstehe noch nicht alles. Dann nehme ich die Spätvorstellung.", "Je ne comprends pas encore tout. Alors je prends la séance tardive."),
        ("B", "Gut. Wie viele Karten möchten Sie, und welche Reihe?", "Bien. Combien de billets voulez-vous, et quel rang ?"),
        ("A", "Eine Karte, bitte, in der Mitte, nicht zu nah an der Leinwand.", "Un billet, s'il vous plaît, au milieu, pas trop près de l'écran."),
        ("B", "Reihe zehn, Platz acht ist frei. Das kostet neun Euro fünfzig, für Studenten acht Euro.", "Rang dix, la place huit est libre. Cela coûte neuf euros cinquante, huit euros pour les étudiants."),
        ("A", "Ich bin Student. Hier ist mein Ausweis.", "Je suis étudiant. Voici ma carte."),
        ("B", "Dann sind es acht Euro. Wollen Sie dazu noch Popcorn? Das große Menü ist heute günstiger.", "Alors ça fait huit euros. Voulez-vous aussi du pop-corn ? Le grand menu est moins cher aujourd'hui."),
    ]),
    ("Au stade", [
        ("A", "Los, beeil dich, der Anpfiff ist in fünf Minuten!", "Allez, dépêche-toi, le coup d'envoi est dans cinq minutes !"),
        ("B", "Ich komme ja schon! Ich habe meinen Fanschal nicht gefunden.", "J'arrive ! Je n'ai pas trouvé mon écharpe de supporter."),
        ("A", "Egal. Hast du die Tickets? Wir haben Stehplätze in der Kurve.", "Peu importe. As-tu les billets ? Nous avons des places debout dans le virage."),
        ("B", "Hier, beide Tickets. Siehst du, die Spieler laufen schon auf den Rasen!", "Voici, les deux billets. Tu vois, les joueurs entrent déjà sur la pelouse !"),
        ("A", "Unsere Mannschaft spielt heute gegen den Tabellenführer.", "Notre équipe joue aujourd'hui contre le leader du classement."),
        ("B", "Dann wird es schwer. Aber wir haben den besseren Torwart.", "Alors ce sera dur. Mais nous avons le meilleur gardien."),
        ("A", "Foul! Der Schiedsrichter pfeift Elfmeter!", "Faute ! L'arbitre siffle un penalty !"),
        ("B", "Elfmeter für uns! Der Kapitän nimmt Anlauf ... und Tor!", "Penalty pour nous ! Le capitaine prend son élan... et but !"),
        ("A", "Wahnsinn, wir führen! Ich schreie so laut, dass ich kaum noch sprechen kann.", "C'est de la folie, nous menons ! Je crie si fort que je peux à peine parler."),
        ("B", "Ich auch! Morgen sind wir beide heiser.", "Moi aussi ! Demain nous serons tous les deux enroués."),
    ]),
    ("À la plage", [
        ("A", "Schau mal, die rote Flagge! Heute dürfen wir nicht ins Wasser.", "Regarde, le drapeau rouge ! Aujourd'hui nous n'avons pas le droit d'aller dans l'eau."),
        ("B", "Warum nicht? Das Meer sieht doch ganz ruhig aus.", "Pourquoi pas ? La mer a pourtant l'air très calme."),
        ("A", "Die Wellen sind gefährlich, hat der Rettungsschwimmer gesagt. Es gibt starke Strömungen.", "Les vagues sont dangereuses, a dit le maître-nageur. Il y a de forts courants."),
        ("B", "Schade. Dann bauen wir eine Sandburg.", "Dommage. Alors construisons un château de sable."),
        ("A", "Gute Idee. Ich hole Eimer und Schaufel aus der Tasche.", "Bonne idée. Je sors le seau et la pelle du sac."),
        ("B", "Sieh mal, hier liegen so viele Muscheln! Die sammle ich für die Burg.", "Regarde, il y a tellement de coquillages ici ! Je les ramasse pour le château."),
        ("A", "Hast du dich schon eingecremt? Die Sonne ist heute stark.", "T'es-tu déjà mis de la crème ? Le soleil est fort aujourd'hui."),
        ("B", "Ja, vor einer Stunde. Du auch? Dein Rücken ist schon ganz rot.", "Oui, il y a une heure. Et toi ? Ton dos est déjà tout rouge."),
        ("A", "Oh nein, dann gehe ich lieber unter den Sonnenschirm.", "Oh non, alors je vais plutôt sous le parasol."),
        ("B", "Gut. Aber wir müssen schnell sein, sonst kommt die Flut vor der Burg!", "Bien. Mais nous devons faire vite, sinon la marée montante arrive avant le château !"),
    ]),
    ("Le temps qu'il fait", [
        ("A", "Sieh mal aus dem Fenster: Es schneit!", "Regarde par la fenêtre : il neige !"),
        ("B", "Du freust dich ja wie ein Kind! Hast du noch nie Schnee gesehen?", "Tu te réjouis comme un enfant ! N'as-tu jamais vu de neige ?"),
        ("A", "Nein, in Kamerun gibt es keinen Schnee. Ich muss ihn unbedingt anfassen.", "Non, au Cameroun il n'y a pas de neige. Il faut absolument que je la touche."),
        ("B", "Dann zieh dich warm an. Draußen sind es minus drei Grad.", "Alors habille-toi chaudement. Dehors il fait moins trois degrés."),
        ("A", "Minus drei? Brr! Ich habe keine Mütze und keine Handschuhe.", "Moins trois ? Brr ! Je n'ai ni bonnet ni gants."),
        ("B", "Du kannst meine alten nehmen. Und nimm den dicken Schal.", "Tu peux prendre mes vieux. Et prends la grosse écharpe."),
        ("A", "Das ist lieb von dir! Ist es auf den Straßen nicht glatt?", "C'est gentil de ta part ! Les rues ne sont-elles pas glissantes ?"),
        ("B", "Doch, es gibt Glatteis. Geh langsam und mach kleine Schritte.", "Si, il y a du verglas. Marche lentement et fais de petits pas."),
        ("A", "Wie ein Pinguin! Und was machen die Leute im Winter sonst?", "Comme un pingouin ! Et que font les gens d'autre en hiver ?"),
        ("B", "Sie fahren Schlitten und trinken heißen Tee. Du wirst den Winter lieben!", "Ils font de la luge et boivent du thé chaud. Tu vas adorer l'hiver !"),
    ]),
    ("Projets de vacances", [
        ("A", "Wohin sollen wir im Herbst fahren? Ich habe zwei Wochen Urlaub.", "Où devrions-nous aller en automne ? J'ai deux semaines de congé."),
        ("B", "Ich möchte gern nach Berlin fahren. Dort gibt es viele Sehenswürdigkeiten.", "J'aimerais aller à Berlin. Il y a beaucoup de monuments à visiter là-bas."),
        ("A", "Berlin ist teuer. Wo können wir übernachten?", "Berlin est cher. Où pouvons-nous dormir ?"),
        ("B", "In einer Jugendherberge. Dort kostet ein Bett nur zwanzig Euro pro Nacht.", "Dans une auberge de jeunesse. Un lit n'y coûte que vingt euros par nuit."),
        ("A", "Und womit fahren wir? Der Zug ist billiger als das Flugzeug.", "Et avec quoi voyageons-nous ? Le train est moins cher que l'avion."),
        ("B", "Mit dem Zug. Ich habe im Reiseführer gelesen, dass die Fahrt sechs Stunden dauert.", "En train. J'ai lu dans le guide de voyage que le trajet dure six heures."),
        ("A", "Was möchtest du dort unbedingt sehen?", "Qu'est-ce que tu veux absolument voir là-bas ?"),
        ("B", "Das Brandenburger Tor und die Reste der Mauer. Und du?", "La porte de Brandebourg et les vestiges du Mur. Et toi ?"),
        ("A", "Ich will auf den Fernsehturm. Wenn das Wetter schön ist, sieht man die ganze Stadt.", "Je veux monter à la tour de télévision. Quand il fait beau, on voit toute la ville."),
        ("B", "Dann buchen wir morgen die Tickets, und im Oktober geht es los!", "Alors nous réservons les billets demain, et en octobre nous partons !"),
    ]),
    ("Bagages perdus", [
        ("A", "Mein Koffer ist nicht auf dem Gepäckband angekommen.", "Ma valise n'est pas arrivée sur le tapis à bagages."),
        ("B", "Das tut mir leid. Mit welchem Flug sind Sie angekommen?", "Je suis désolé. Avec quel vol êtes-vous arrivé ?"),
        ("A", "Mit dem Flug aus Douala, um sechs Uhr morgens.", "Avec le vol de Douala, à six heures du matin."),
        ("B", "Bitte füllen Sie dieses Formular aus. Beschreiben Sie auch den Inhalt Ihres Koffers.", "Veuillez remplir ce formulaire. Décrivez aussi le contenu de votre valise."),
        ("A", "Es sind Kleidung, Schuhe und ein Laptop darin. Außerdem hängt ein gelber Anhänger am Griff.", "Il y a des vêtements, des chaussures et un ordinateur portable dedans. De plus, une étiquette jaune est accrochée à la poignée."),
        ("B", "Das hilft uns sehr. Wo wohnen Sie in Deutschland?", "Cela nous aide beaucoup. Où logez-vous en Allemagne ?"),
        ("A", "Im Hotel Linde in Frankfurt, bis Sonntag.", "À l'hôtel Linde à Francfort, jusqu'à dimanche."),
        ("B", "Wir liefern den Koffer ins Hotel, sobald wir ihn gefunden haben.", "Nous livrons la valise à l'hôtel dès que nous l'aurons trouvée."),
        ("A", "Und was mache ich bis dahin? Ich habe keine Zahnbürste und keine Kleidung.", "Et que fais-je d'ici là ? Je n'ai ni brosse à dents ni vêtements."),
        ("B", "Wir geben Ihnen ein Notfallpaket und fünfzig Euro für das Nötigste. Spätestens in vierundzwanzig Stunden melden wir uns.", "Nous vous donnons un kit de dépannage et cinquante euros pour le strict nécessaire. Nous vous contactons dans vingt-quatre heures au plus tard."),
    ]),
    ("Objet trouvé", [
        ("A", "Ich habe eine Geldbörse auf der Parkbank gefunden. Was soll ich tun?", "J'ai trouvé un porte-monnaie sur un banc du parc. Que dois-je faire ?"),
        ("B", "Dann sind Sie hier richtig, das ist das Fundbüro. Wo haben Sie sie gefunden?", "Alors vous êtes au bon endroit, ici c'est le bureau des objets trouvés. Où l'avez-vous trouvé ?"),
        ("A", "Im Stadtpark, neben dem Spielplatz, heute Morgen um acht.", "Dans le parc municipal, à côté de l'aire de jeux, ce matin à huit heures."),
        ("B", "Ist Geld drin? Wir müssen den Inhalt gemeinsam zählen.", "Y a-t-il de l'argent dedans ? Nous devons compter le contenu ensemble."),
        ("A", "Ja, etwa vierzig Euro, eine Bankkarte und ein Führerschein.", "Oui, environ quarante euros, une carte bancaire et un permis de conduire."),
        ("B", "Sehr gut, dann finden wir den Besitzer sicher. Der Führerschein hat ja eine Adresse.", "Très bien, alors nous trouverons sûrement le propriétaire. Le permis comporte une adresse."),
        ("A", "Bekommt der Besitzer die Geldbörse sofort?", "Le propriétaire récupère-t-il le porte-monnaie tout de suite ?"),
        ("B", "Wir rufen ihn heute noch an. Er kann sie morgen abholen.", "Nous l'appelons aujourd'hui encore. Il peut venir le chercher demain."),
        ("A", "Gibt es eigentlich einen Finderlohn?", "Y a-t-il d'ailleurs une récompense pour celui qui trouve ?"),
        ("B", "Ja, aber nur, wenn der Besitzer es möchte. Auf jeden Fall war das sehr ehrlich von Ihnen.", "Oui, mais seulement si le propriétaire le souhaite. En tout cas, c'était très honnête de votre part."),
    ]),
    ("Déclarer un vol", [
        ("A", "Mein Fahrrad ist weg! Ich habe es um acht Uhr vor dem Bahnhof angeschlossen.", "Mon vélo a disparu ! Je l'avais attaché à huit heures devant la gare."),
        ("B", "Beruhigen Sie sich bitte. Ich nehme eine Anzeige auf. Wie sieht das Fahrrad aus?", "Calmez-vous, s'il vous plaît. Je prends votre plainte. À quoi ressemble le vélo ?"),
        ("A", "Es ist ein grünes Mountainbike mit einem schwarzen Sattel und einer Klingel.", "C'est un VTT vert avec une selle noire et une sonnette."),
        ("B", "Kennen Sie die Rahmennummer? Sie steht normalerweise unten am Rahmen.", "Connaissez-vous le numéro de cadre ? Il se trouve normalement en bas du cadre."),
        ("A", "Die habe ich zu Hause aufgeschrieben. Ich kann sie morgen bringen.", "Je l'ai notée chez moi. Je peux l'apporter demain."),
        ("B", "Gut. Was für ein Schloss hatten Sie?", "Bien. Quel genre d'antivol aviez-vous ?"),
        ("A", "Ein Kettenschloss. Ich verstehe nicht, wie man das aufbrechen kann!", "Un antivol à chaîne. Je ne comprends pas comment on peut le forcer !"),
        ("B", "Leider kommen solche Fälle oft vor. Waren Sie versichert?", "Malheureusement ce genre de cas arrive souvent. Étiez-vous assuré ?"),
        ("A", "Ja, ich habe eine Hausratversicherung. Brauche ich ein Dokument von Ihnen?", "Oui, j'ai une assurance habitation. Ai-je besoin d'un document de votre part ?"),
        ("B", "Ja, die Anzeige mit der Aktennummer. Hier ist sie. Wir melden uns, wenn wir das Rad finden.", "Oui, la plainte avec le numéro de dossier. La voici. Nous vous contactons si nous retrouvons le vélo."),
    ]),
    ("Chez le coiffeur", [
        ("A", "Wie hätten Sie es heute gern? Wieder wie beim letzten Mal?", "Comment le voulez-vous aujourd'hui ? Comme la dernière fois ?"),
        ("B", "Nein, diesmal an den Seiten etwas kürzer und oben nur ein bisschen.", "Non, cette fois un peu plus court sur les côtés et seulement un petit peu sur le dessus."),
        ("A", "Soll ich den Bart auch trimmen?", "Dois-je aussi tailler la barbe ?"),
        ("B", "Ja, bitte. Aber nicht zu kurz. Meine Frau mag ihn so.", "Oui, s'il vous plaît. Mais pas trop court. Ma femme l'aime ainsi."),
        ("A", "Dann nehme ich nur die Ränder weg. Soll ich den Nacken rasieren?", "Alors je ne retire que les bords. Dois-je raser la nuque ?"),
        ("B", "Ja, mit dem Rasierer, aber vorsichtig. Das letzte Mal hat es gebrannt.", "Oui, au rasoir, mais avec précaution. La dernière fois, ça a brûlé."),
        ("A", "Keine Sorge, ich arbeite langsam. Ist das Wasser warm genug?", "Pas d'inquiétude, je travaille lentement. L'eau est-elle assez chaude ?"),
        ("B", "Ja, es ist perfekt. Hier ist es viel gemütlicher als bei meinem alten Friseur.", "Oui, elle est parfaite. Ici c'est bien plus agréable que chez mon ancien coiffeur."),
        ("A", "So, fertig! Schauen Sie in den Spiegel. Gefällt es Ihnen?", "Voilà, terminé ! Regardez dans le miroir. Cela vous plaît-il ?"),
        ("B", "Wunderbar, ich sehe zehn Jahre jünger aus! Dann zahle ich gern den Preis für zwei Schnitte.", "Merveilleux, j'ai l'air dix ans plus jeune ! Alors je paie volontiers le prix de deux coupes."),
    ]),
    ("À la caisse du supermarché", [
        ("A", "Bitte legen Sie Ihre Sachen auf das Band.", "Posez vos affaires sur le tapis, s'il vous plaît."),
        ("B", "Moment, ich habe noch Pfandflaschen dabei. Kann ich die hier abgeben?", "Un instant, j'ai encore des bouteilles consignées avec moi. Puis-je les rendre ici ?"),
        ("A", "Ja, stellen Sie sie in den Automaten dort drüben. Er druckt Ihnen einen Pfandbon.", "Oui, mettez-les dans la machine là-bas. Elle vous imprime un bon de consigne."),
        ("B", "Gut, hier ist der Bon. Kann ich ihn gleich einlösen?", "Bien, voici le bon. Puis-je l'utiliser tout de suite ?"),
        ("A", "Natürlich. Dann sind es achtzehn Euro sechzig, minus ein Euro fünfzig Pfand: siebzehn Euro zehn.", "Bien sûr. Alors cela fait dix-huit euros soixante, moins un euro cinquante de consigne : dix-sept euros dix."),
        ("B", "Ich habe auch einen Rabattcoupon für Joghurt. Gilt er noch?", "J'ai aussi un coupon de réduction pour des yaourts. Est-il encore valable ?"),
        ("A", "Bis heute, er ist also noch gültig. Ich ziehe zwanzig Cent ab. Wie möchten Sie zahlen?", "Jusqu'à aujourd'hui, donc il est encore valable. Je déduis vingt centimes. Comment voulez-vous payer ?"),
        ("B", "Bar. Ich habe genau zwanzig Euro, das reicht doch?", "En espèces. J'ai exactement vingt euros, cela suffit, non ?"),
        ("A", "Ja, und ich gebe Ihnen drei Euro zehn zurück. Brauchen Sie eine Tüte?", "Oui, et je vous rends trois euros dix. Avez-vous besoin d'un sac ?"),
        ("B", "Nein, ich habe meine Stofftasche dabei. Schönen Feierabend noch!", "Non, j'ai mon sac en tissu avec moi. Bonne fin de journée !"),
    ]),
    ("Commander une pizza", [
        ("A", "Eine Pizza Margherita, bitte, aber ohne Oliven.", "Une pizza Margherita, s'il vous plaît, mais sans olives."),
        ("B", "Kein Problem. Möchten Sie sie hier essen oder zum Mitnehmen?", "Pas de problème. Voulez-vous la manger ici ou à emporter ?"),
        ("A", "Zum Mitnehmen. Gibt es die Pizza auch halb-halb? Meine Tochter mag Salami.", "À emporter. Peut-on avoir la pizza moitié-moitié ? Ma fille aime le salami."),
        ("B", "Ja, halb Margherita, halb Salami. Wollen Sie extra Käse?", "Oui, moitié Margherita, moitié salami. Voulez-vous du fromage en plus ?"),
        ("A", "Nein, aber mit Knoblauchsoße, bitte. Wie viel kostet das?", "Non, mais avec de la sauce à l'ail, s'il vous plaît. Combien cela coûte-t-il ?"),
        ("B", "Neun Euro fünfzig, die Soße kostet fünfzig Cent extra.", "Neuf euros cinquante, la sauce coûte cinquante centimes de plus."),
        ("A", "Okay. Wie lange muss ich warten? Wir haben großen Hunger.", "D'accord. Combien de temps dois-je attendre ? Nous avons très faim."),
        ("B", "Der Ofen ist heiß, es dauert nur zehn Minuten. Setzen Sie sich so lange auf die Bank.", "Le four est chaud, cela ne prend que dix minutes. Asseyez-vous en attendant sur le banc."),
        ("A", "Gut. Haben Sie auch etwas Süßes, zum Beispiel Tiramisu?", "Bien. Avez-vous aussi quelque chose de sucré, par exemple du tiramisu ?"),
        ("B", "Tiramisu haben wir leider nicht, aber frisches Eis. Soll ich Ihnen zwei Kugeln einpacken?", "Du tiramisu, nous n'en avons malheureusement pas, mais de la glace fraîche. Dois-je vous emballer deux boules ?"),
    ]),
    ("Une livraison", [
        ("A", "Lieferservice Hartmann! Sie haben ein Sofa bestellt, richtig?", "Service de livraison Hartmann ! Vous avez commandé un canapé, c'est bien ça ?"),
        ("B", "Ja, genau. Es ist ziemlich groß. Kommt es überhaupt durch die Tür?", "Oui, exactement. Il est assez grand. Passe-t-il seulement par la porte ?"),
        ("A", "Wir probieren es. Wohnen Sie im dritten Stock? Gibt es einen Aufzug?", "Nous essayons. Habitez-vous au troisième étage ? Y a-t-il un ascenseur ?"),
        ("B", "Leider nein, nur eine enge Treppe.", "Malheureusement non, seulement un escalier étroit."),
        ("A", "Dann tragen wir es zu zweit. Bitte machen Sie den Flur frei.", "Alors nous le portons à deux. Dégagez le couloir, s'il vous plaît."),
        ("B", "Sofort, ich räume die Schuhe weg. Das Sofa kommt ins Wohnzimmer, ans Fenster.", "Tout de suite, je range les chaussures. Le canapé va dans le salon, près de la fenêtre."),
        ("A", "Geschafft! Das war knapp, aber es passt.", "Ça y est ! C'était juste, mais ça passe."),
        ("B", "Es sieht toll aus! Nehmen Sie die Folie bitte wieder mit?", "Il est superbe ! Emportez-vous le film plastique, s'il vous plaît ?"),
        ("A", "Klar, die entsorgen wir. Bitte unterschreiben Sie noch den Lieferschein.", "Bien sûr, nous la jetons. Signez encore le bon de livraison, s'il vous plaît."),
        ("B", "Hier, bitte. Jetzt probiere ich es sofort aus, ich setze mich gleich drauf!", "Voici. Maintenant je l'essaie tout de suite, je m'assieds dessus !"),
    ]),
    ("Le wifi à la maison", [
        ("A", "Mein Internet geht seit heute Morgen nicht mehr. Kannst du mir helfen?", "Mon internet ne marche plus depuis ce matin. Peux-tu m'aider ?"),
        ("B", "Klar. Leuchtet an deinem Router das grüne Lämpchen?", "Bien sûr. Le petit voyant vert de ton routeur est-il allumé ?"),
        ("A", "Nein, es blinkt rot. Was bedeutet das?", "Non, il clignote en rouge. Qu'est-ce que ça veut dire ?"),
        ("B", "Das heißt, der Router hat keine Verbindung. Hast du das Kabel kontrolliert?", "Cela veut dire que le routeur n'a pas de connexion. As-tu vérifié le câble ?"),
        ("A", "Ja, das Kabel steckt fest in der Wand. Es sitzt noch richtig.", "Oui, le câble est bien enfoncé dans le mur. Il est encore bien en place."),
        ("B", "Dann zieh den Stecker aus der Steckdose, warte eine Minute und steck ihn wieder ein.", "Alors débranche la prise du secteur, attends une minute et rebranche-la."),
        ("A", "Okay, ich warte ... So, jetzt blinkt es grün. Ist das gut?", "D'accord, j'attends... Voilà, maintenant il clignote en vert. Est-ce bon signe ?"),
        ("B", "Ja, gleich ist es fertig. Dein Handy sollte sich automatisch verbinden.", "Oui, c'est bientôt prêt. Ton téléphone devrait se connecter automatiquement."),
        ("A", "Es funktioniert! Ich kann wieder Videos sehen. Wie hast du das gemacht?", "Ça marche ! Je peux de nouveau regarder des vidéos. Comment as-tu fait ?"),
        ("B", "Das ist ein alter Trick: Ausschalten und wieder einschalten, das hilft fast immer.", "C'est une vieille astuce : éteindre et rallumer, ça aide presque toujours."),
    ]),
    ("Présenter ses parents", [
        ("A", "Willst du meine Eltern sehen? Hier ist ein Foto vom letzten Weihnachtsfest.", "Veux-tu voir mes parents ? Voici une photo du dernier Noël."),
        ("B", "Wie schön! Das ist deine Mutter, oder? Ihr seht euch sehr ähnlich.", "Comme c'est beau ! C'est ta mère, n'est-ce pas ? Vous vous ressemblez beaucoup."),
        ("A", "Ja, sie heißt Marie. Sie arbeitet als Krankenschwester im Krankenhaus.", "Oui, elle s'appelle Marie. Elle travaille comme infirmière à l'hôpital."),
        ("B", "Und dein Vater? Was macht er beruflich?", "Et ton père ? Que fait-il comme métier ?"),
        ("A", "Er ist Lehrer. Er hat dreißig Jahre Mathematik unterrichtet, jetzt ist er in Rente.", "Il est enseignant. Il a enseigné les mathématiques pendant trente ans, maintenant il est à la retraite."),
        ("B", "Das ist ein langes Berufsleben! Wohnen deine Eltern noch in Kamerun?", "C'est une longue vie professionnelle ! Tes parents habitent-ils toujours au Cameroun ?"),
        ("A", "Ja, in Bafoussam, in einem kleinen Haus mit Garten. Sie bauen Gemüse an.", "Oui, à Bafoussam, dans une petite maison avec jardin. Ils cultivent des légumes."),
        ("B", "Besuchen sie dich manchmal in Deutschland?", "Viennent-ils parfois te rendre visite en Allemagne ?"),
        ("A", "Noch nie, aber nächsten Sommer kommen sie zum ersten Mal. Ich habe schon die Tickets gekauft.", "Jamais encore, mais l'été prochain ils viennent pour la première fois. J'ai déjà acheté les billets."),
        ("B", "Das ist toll! Darf ich deine Eltern dann auch kennenlernen?", "C'est génial ! Pourrai-je alors aussi faire la connaissance de tes parents ?"),
    ]),
    ("Acheter un billet de train", [
        ("A", "Bitte, können Sie mir kurz helfen? Ich verstehe den Fahrkartenautomaten nicht.", "S'il vous plaît, pouvez-vous m'aider un instant ? Je ne comprends pas le distributeur de billets."),
        ("B", "Gern. Wohin möchten Sie denn fahren?", "Volontiers. Où voulez-vous donc aller ?"),
        ("A", "Nach Freiburg, morgen früh. Aber es soll möglichst billig sein.", "À Fribourg, demain matin. Mais ça doit être le moins cher possible."),
        ("B", "Dann drücken Sie auf 'Sparpreis'. Der ist günstiger, aber Sie müssen genau diesen Zug nehmen.", "Alors appuyez sur « Sparpreis ». Il est moins cher, mais vous devez prendre exactement ce train."),
        ("A", "Das ist kein Problem. Welche Uhrzeit nehme ich?", "Ce n'est pas un problème. Quelle heure dois-je choisir ?"),
        ("B", "Die Verbindung um 8:05 Uhr ist gut. Sie kommen um 11:30 Uhr an.", "La liaison de 8h05 est bien. Vous arrivez à 11h30."),
        ("A", "Und wie viel kostet das? Ich sehe auf dem Bildschirm einunddreißig Euro.", "Et combien cela coûte-t-il ? Je vois trente et un euros à l'écran."),
        ("B", "Genau. Wollen Sie mit Münzen oder mit Karte zahlen?", "Exactement. Voulez-vous payer avec des pièces ou par carte ?"),
        ("A", "Ich habe nur Scheine. Nimmt der Automat Geldscheine?", "Je n'ai que des billets. Le distributeur accepte-t-il les billets de banque ?"),
        ("B", "Ja, stecken Sie den Schein in den Schlitz rechts. Dann kommt das Ticket unten heraus.", "Oui, glissez le billet dans la fente à droite. Le ticket sort ensuite en bas."),
    ]),
    ("Louer un vélo", [
        ("A", "Hi, habt ihr auch Elektroräder? Ich habe heute einen weiten Weg vor mir.", "Salut, avez-vous aussi des vélos électriques ? J'ai un long trajet à faire aujourd'hui."),
        ("B", "Klar! Wir haben E-Bikes mit einem starken Akku. Wohin soll es denn gehen?", "Bien sûr ! Nous avons des vélos électriques avec une batterie puissante. Où voulez-vous aller ?"),
        ("A", "Zum Schloss Neuenburg, das sind ungefähr fünfundvierzig Kilometer hin und zurück.", "Au château de Neuenburg, cela fait environ quarante-cinq kilomètres aller-retour."),
        ("B", "Das schafft der Akku locker. Er hält bis zu achtzig Kilometer.", "La batterie y arrive sans problème. Elle tient jusqu'à quatre-vingts kilomètres."),
        ("A", "Super! Was kostet ein E-Bike für einen halben Tag?", "Super ! Combien coûte un vélo électrique pour une demi-journée ?"),
        ("B", "Fünfundzwanzig Euro. Dazu kommt eine Kaution von hundert Euro, die Sie am Abend zurückbekommen.", "Vingt-cinq euros. S'y ajoute une caution de cent euros que vous récupérez le soir."),
        ("A", "Gibt es ein Schloss und einen Helm dazu?", "Y a-t-il aussi un antivol et un casque ?"),
        ("B", "Beides ist dabei. Der Helm hängt am Lenker.", "Les deux sont compris. Le casque est accroché au guidon."),
        ("A", "Wie schalte ich die Unterstützung ein?", "Comment activer l'assistance ?"),
        ("B", "Mit dem Knopf links am Lenker. Fahren Sie vorsichtig und vergessen Sie die Pause nicht!", "Avec le bouton à gauche sur le guidon. Roulez prudemment et n'oubliez pas de faire une pause !"),
    ]),
    ("Au camping", [
        ("A", "Kannst du mir kurz helfen? Mein Zelt steht ganz schief.", "Peux-tu m'aider un instant ? Ma tente est complètement de travers."),
        ("B", "Klar, ich komme. Du hast die Heringe nicht tief genug in den Boden geschlagen.", "Bien sûr, j'arrive. Tu n'as pas assez enfoncé les piquets dans le sol."),
        ("A", "Ich habe keinen Hammer dabei. Kann ich deinen benutzen?", "Je n'ai pas de marteau. Puis-je utiliser le tien ?"),
        ("B", "Hier, bitte. Schlag sie schräg in den Boden, dann halten sie besser.", "Tiens. Enfonce-les en biais dans le sol, ils tiendront mieux."),
        ("A", "Jetzt steht es gerade! Und wo kann ich mein Wasser holen?", "Maintenant elle est droite ! Et où puis-je aller chercher de l'eau ?"),
        ("B", "Am Waschhaus, hinter der Rezeption. Das Wasser ist dort Trinkwasser.", "Au bloc sanitaire, derrière la réception. L'eau y est potable."),
        ("A", "Ab wann ist hier Nachtruhe? Ich möchte morgen früh wandern.", "À partir de quand le silence est-il de rigueur ici ? Je voudrais partir en randonnée demain matin."),
        ("B", "Ab zweiundzwanzig Uhr. Dann sind alle Gäste leise.", "À partir de vingt-deux heures. Alors tous les clients font silence."),
        ("A", "Gut. Hoffentlich regnet es heute Nacht nicht.", "Bien. J'espère qu'il ne pleuvra pas cette nuit."),
        ("B", "Der Wetterbericht sagt: trocken. Morgen früh zeige ich dir den Weg zum Aussichtsturm.", "La météo dit : temps sec. Demain matin je te montrerai le chemin vers la tour panoramique."),
    ]),
]

# --- Vocabulaire supplémentaire ---
VOCAB_EXTRA = [
    ("Personnes", "der Mensch", "l'être humain"),
    ("Personnes", "die Person", "la personne"),
    ("Personnes", "der Freund", "l'ami"),
    ("Personnes", "die Freundin", "l'amie"),
    ("Personnes", "der Herr", "le monsieur"),
    ("Personnes", "der Junge", "le garçon"),
    ("Personnes", "das Mädchen", "la fille"),
    ("Personnes", "der Nachbar", "le voisin"),
    ("Personnes", "der Gast", "l'invité"),
    ("Personnes", "der Chef", "le patron"),
    ("Personnes", "der Kollege", "le collègue"),
    ("Personnes", "die Leute", "les gens"),
    ("Personnes", "der Name", "le nom"),
    ("Personnes", "das Baby", "le bébé"),
    ("Famille", "die Eltern", "les parents"),
    ("Famille", "die Geschwister", "les frères et sœurs"),
    ("Famille", "die Großmutter", "la grand-mère"),
    ("Famille", "der Großvater", "le grand-père"),
    ("Famille", "die Oma", "la mamie"),
    ("Famille", "der Opa", "le papi"),
    ("Famille", "der Onkel", "l'oncle"),
    ("Famille", "die Tante", "la tante"),
    ("Famille", "der Cousin", "le cousin"),
    ("Famille", "die Cousine", "la cousine"),
    ("Famille", "der Neffe", "le neveu"),
    ("Famille", "die Nichte", "la nièce"),
    ("Famille", "der Enkel", "le petit-fils"),
    ("Famille", "der Ehemann", "le mari"),
    ("Famille", "die Ehefrau", "l'épouse"),
    ("Corps humain", "der Körper", "le corps"),
    ("Corps humain", "der Kopf", "la tête"),
    ("Corps humain", "das Gesicht", "le visage"),
    ("Corps humain", "das Auge", "l'œil"),
    ("Corps humain", "das Ohr", "l'oreille"),
    ("Corps humain", "die Nase", "le nez"),
    ("Corps humain", "der Mund", "la bouche"),
    ("Corps humain", "der Zahn", "la dent"),
    ("Corps humain", "das Haar", "le cheveu"),
    ("Corps humain", "der Hals", "le cou"),
    ("Corps humain", "der Arm", "le bras"),
    ("Corps humain", "die Hand", "la main"),
    ("Corps humain", "der Finger", "le doigt"),
    ("Corps humain", "das Bein", "la jambe"),
    ("Corps humain", "der Fuß", "le pied"),
    ("Corps humain", "der Bauch", "le ventre"),
    ("Corps humain", "der Rücken", "le dos"),
    ("Corps humain", "das Herz", "le cœur"),
    ("Corps humain", "das Knie", "le genou"),
    ("Maison", "das Fenster", "la fenêtre"),
    ("Maison", "die Tür", "la porte"),
    ("Maison", "der Garten", "le jardin"),
    ("Maison", "das Schlafzimmer", "la chambre à coucher"),
    ("Maison", "das Wohnzimmer", "le salon"),
    ("Maison", "der Balkon", "le balcon"),
    ("Maison", "die Treppe", "l'escalier"),
    ("Maison", "der Boden", "le sol"),
    ("Maison", "die Wand", "le mur"),
    ("Maison", "das Dach", "le toit"),
    ("Maison", "der Keller", "la cave"),
    ("Maison", "der Flur", "le couloir"),
    ("Maison", "die Toilette", "les toilettes"),
    ("Maison", "die Dusche", "la douche"),
    ("Maison", "der Schlüssel", "la clé"),
    ("Maison", "die Miete", "le loyer"),
    ("Meubles et objets", "der Tisch", "la table"),
    ("Meubles et objets", "der Stuhl", "la chaise"),
    ("Meubles et objets", "das Bett", "le lit"),
    ("Meubles et objets", "der Schrank", "l'armoire"),
    ("Meubles et objets", "das Sofa", "le canapé"),
    ("Meubles et objets", "die Lampe", "la lampe"),
    ("Meubles et objets", "der Spiegel", "le miroir"),
    ("Meubles et objets", "der Teppich", "le tapis"),
    ("Meubles et objets", "das Regal", "l'étagère"),
    ("Meubles et objets", "die Tasche", "le sac"),
    ("Meubles et objets", "das Buch", "le livre"),
    ("Meubles et objets", "der Stift", "le stylo"),
    ("Meubles et objets", "das Papier", "le papier"),
    ("Meubles et objets", "die Flasche", "la bouteille"),
    ("Meubles et objets", "das Glas", "le verre"),
    ("Meubles et objets", "die Tasse", "la tasse"),
    ("Meubles et objets", "der Teller", "l'assiette"),
    ("Meubles et objets", "der Löffel", "la cuillère"),
    ("Meubles et objets", "das Messer", "le couteau"),
    ("Meubles et objets", "die Gabel", "la fourchette"),
    ("Meubles et objets", "der Topf", "la casserole"),
    ("Meubles et objets", "der Kühlschrank", "le réfrigérateur"),
    ("Nourriture", "das Essen", "le repas"),
    ("Nourriture", "das Frühstück", "le petit-déjeuner"),
    ("Nourriture", "das Mittagessen", "le déjeuner"),
    ("Nourriture", "das Abendessen", "le dîner"),
    ("Nourriture", "das Fleisch", "la viande"),
    ("Nourriture", "der Fisch", "le poisson"),
    ("Nourriture", "das Hähnchen", "le poulet"),
    ("Nourriture", "das Ei", "l'œuf"),
    ("Nourriture", "der Käse", "le fromage"),
    ("Nourriture", "die Butter", 
