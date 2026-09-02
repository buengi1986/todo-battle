import os
import sqlite3
import secrets
import string
import math
import tempfile
import hashlib
import hmac
import json
import io
import time
import shutil
import zipfile
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path, PurePosixPath
from urllib.parse import quote
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    import requests
except ImportError:
    requests = None

from flask import Flask, abort, render_template, request, jsonify, redirect, url_for, send_file, session, g
from jinja2 import TemplateSyntaxError
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)
app.secret_key = os.environ['FLASK_SECRET_KEY']
app.config['JSON_AS_ASCII'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = True
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=24)
app.config['SESSION_REFRESH_EACH_REQUEST'] = True
app.config['PREFERRED_URL_SCHEME'] = 'https'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.environ.get('TODOBATTLE_DB_FILE', os.path.join(BASE_DIR, "todobattle.db"))
MAX_BACKUP_ROWS = 20000
ADMIN_USERNAME = 'buengi1986'
DEMO_USERNAME = 'demo'
LEGACY_ADMIN_EMAIL = 'stefanbuenger@hotmail.de'
LEGACY_DEMO_EMAIL = 'demo@demo.com'
ADMIN_PATH = os.environ.get('ADMIN_PATH', 'verwaltung-8f4c2d71').strip('/') or 'verwaltung-8f4c2d71'
AUDIT_AUFBEWAHRUNG_TAGE = 90
SESSION_INAKTIVITAET_SEKUNDEN = 24 * 60 * 60
MAX_LOGIN_FEHLVERSUCHE = 5
UPDATE_MAX_DATEIEN = 30
UPDATE_MAX_ENTPACKT = 5 * 1024 * 1024
PYTHONANYWHERE_API_TOKEN = (
    os.environ.get('API_TOKEN', '').strip()
    or os.environ.get('PYTHONANYWHERE_API_TOKEN', '').strip()
)
PYTHONANYWHERE_BENUTZER = os.environ.get('PYTHONANYWHERE_USERNAME', 'buengi1986').strip()
PYTHONANYWHERE_DOMAIN = os.environ.get('PYTHONANYWHERE_DOMAIN', 'buengi1986.pythonanywhere.com').strip()
PYTHONANYWHERE_WSGI_DATEI = Path('/var/www/buengi1986_pythonanywhere_com_wsgi.py')
APP_START_TOKEN = secrets.token_urlsafe(16)


# -----------------------------------------------------------------------------
# HILFSFUNKTIONEN
# -----------------------------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _spalte_existiert(cur, tabelle, spalte):
    cur.execute(f"PRAGMA table_info({tabelle})")
    return any(row[1] == spalte for row in cur.fetchall())


def _tabelle_existiert(cur, tabelle):
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tabelle,))
    return bool(cur.fetchone())


def neuer_einladungscode(cur):
    zeichen = string.ascii_uppercase + string.digits
    while True:
        code = ''.join(secrets.choice(zeichen) for _ in range(6))
        cur.execute("SELECT id FROM haushalte WHERE einladungscode = ?", (code,))
        if not cur.fetchone():
            return code


def to_float(value, default=0.0):
    """Wandelt '1,5' oder '1.5' sicher in eine Fliesskommazahl um."""
    if value is None:
        return default
    try:
        return float(str(value).strip().replace(',', '.'))
    except ValueError:
        return default


def fmt_pkt(value):
    """Zeigt Punkte huebsch an: 3 statt 3.0, aber 1,5 statt 1.5"""
    try:
        v = float(value)
    except (TypeError, ValueError):
        return value
    if v == int(v):
        return str(int(v))
    return f"{v:.2f}".rstrip('0').rstrip('.').replace('.', ',')


def berlin_jetzt():
    try:
        return datetime.now(ZoneInfo('Europe/Berlin'))
    except ZoneInfoNotFoundError:
        return datetime.now().astimezone()


app.jinja_env.filters['pkt'] = fmt_pkt


def passwort_fehler(passwort):
    if len(passwort) < 8:
        return 'Das Passwort muss mindestens 8 Zeichen haben.'
    if not any(zeichen.islower() for zeichen in passwort):
        return 'Das Passwort braucht mindestens einen Kleinbuchstaben.'
    if not any(zeichen.isupper() for zeichen in passwort):
        return 'Das Passwort braucht mindestens einen Großbuchstaben.'
    if not any(zeichen.isdigit() for zeichen in passwort):
        return 'Das Passwort braucht mindestens eine Zahl.'
    return None


def session_passwort_token(password_hash):
    geheimnis = app.secret_key if isinstance(app.secret_key, bytes) else str(app.secret_key).encode('utf-8')
    return hmac.new(geheimnis, password_hash.encode('utf-8'), hashlib.sha256).hexdigest()


def session_anmelden(account_id, kontoname, haushalt_id, password_hash):
    session.clear()
    session['account_id'] = account_id
    session['account_name'] = kontoname
    session['account_email'] = kontoname
    session['haushalt_id'] = haushalt_id
    session['password_token'] = session_passwort_token(password_hash)
    session['letzte_nutzung_am'] = time.time()
    session.permanent = True


def ist_admin(account=None):
    konto = account or getattr(g, 'account', None)
    return bool(konto and (
        (konto['username'] or '').lower() == ADMIN_USERNAME
        or (konto['email'] or '').lower() == LEGACY_ADMIN_EMAIL
    ))


def ist_demo(account=None):
    konto = account or getattr(g, 'account', None)
    return bool(konto and (
        (konto['username'] or '').lower() == DEMO_USERNAME
        or (konto['email'] or '').lower() == LEGACY_DEMO_EMAIL
    ))


def nutzername_normalisieren(value):
    return (value or '').strip().lower()


def nutzername_fehler(value, admin_erlaubt=False, demo_erlaubt=False):
    name = nutzername_normalisieren(value)
    if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{2,29}', name):
        return 'Der Nutzername braucht 3 bis 30 Zeichen und darf nur Buchstaben, Zahlen, Punkt, Unterstrich und Bindestrich enthalten.'
    if name == ADMIN_USERNAME and not admin_erlaubt:
        return 'Dieser Nutzername ist reserviert.'
    if name == DEMO_USERNAME and not demo_erlaubt:
        return 'Dieser Nutzername ist reserviert.'
    return None


def interne_konto_kennung(account_id=None):
    kennung = str(account_id) if account_id is not None else secrets.token_hex(8)
    return f'konto-{kennung}-{secrets.token_hex(8)}'


def demo_nicht_erlaubt(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if ist_demo():
            if request.path.startswith('/download_'):
                abort(403, description='Diese Funktion ist im Gast-Demo nicht verfügbar.')
            if request.is_json or request.path in {'/change_password', '/reset_app', '/upload_backup'}:
                return jsonify({'success': False, 'error': 'Diese Einstellung ist im Gast-Demo gesperrt.'}), 403
            return redirect(url_for('home', haushalt_error='Diese Einstellung ist im Gast-Demo gesperrt.'))
        return view_func(*args, **kwargs)
    return wrapper


def audit_schreiben(conn, aktion, objekt_art, objekt_id=None, details=None,
                    account_id=None, account_email=None, haushalt_id=None):
    """Speichert nur die zur Nachvollziehbarkeit nötigen Angaben, niemals IPs oder Passwörter."""
    actor_id = account_id if account_id is not None else session.get('account_id')
    actor_email = account_email if account_email is not None else session.get('account_email', '')
    hh = haushalt_id if haushalt_id is not None else session.get('haushalt_id')
    conn.execute("""
        INSERT INTO audit_log
            (account_id, account_email, haushalt_id, aktion, objekt_art, objekt_id, details, erstellt_am)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        actor_id, actor_email, hh, aktion, objekt_art,
        str(objekt_id) if objekt_id is not None else None,
        json.dumps(details or {}, ensure_ascii=False)[:1000],
        berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S')
    ))


def audit_bereinigen(conn):
    grenze = (berlin_jetzt() - timedelta(days=AUDIT_AUFBEWAHRUNG_TAGE)).strftime('%Y-%m-%d %H:%M:%S')
    conn.execute("""
        INSERT INTO audit_monate (monat, aktion, anzahl)
        SELECT substr(erstellt_am, 1, 7), aktion, COUNT(*)
        FROM audit_log WHERE erstellt_am < ?
        GROUP BY substr(erstellt_am, 1, 7), aktion
        ON CONFLICT(monat, aktion) DO UPDATE SET anzahl = anzahl + excluded.anzahl
    """, (grenze,))
    conn.execute("DELETE FROM audit_log WHERE erstellt_am < ?", (grenze,))


def einstellung_lesen(conn, schluessel, standard=''):
    row = conn.execute("SELECT wert FROM app_einstellungen WHERE schluessel = ?", (schluessel,)).fetchone()
    return row['wert'] if row else standard


def wartungsmodus_aktiv():
    conn = get_db()
    aktiv = einstellung_lesen(conn, 'wartungsmodus', '0') == '1'
    conn.close()
    return aktiv


def update_pfad_erlaubt(name):
    pfad = PurePosixPath(name.replace('\\', '/'))
    teile = pfad.parts
    if not teile or pfad.is_absolute() or '..' in teile or '.' in teile:
        return False
    if teile == ('todo.py',):
        return True
    if len(teile) == 2 and teile[0] == 'templates' and pfad.suffix.lower() == '.html':
        return True
    if len(teile) == 2 and teile[0] == 'static' and pfad.suffix.lower() == '.js':
        return True
    if len(teile) == 2 and teile[0] == 'static' and pfad.suffix.lower() == '.svg':
        return True
    return len(teile) == 3 and teile[:2] == ('static', 'css') and pfad.suffix.lower() == '.css'


def update_svg_pruefen(datei, name):
    erlaubte_elemente = {
        'svg', 'title', 'desc', 'defs', 'linearGradient', 'stop', 'filter',
        'feDropShadow', 'g', 'rect', 'circle', 'line', 'path', 'text'
    }
    try:
        wurzel = ET.parse(datei).getroot()
    except ET.ParseError as error:
        raise ValueError(f'Ungültige SVG-Datei: {name}') from error
    for element in wurzel.iter():
        tag = element.tag.rsplit('}', 1)[-1]
        if tag not in erlaubte_elemente:
            raise ValueError(f'Nicht erlaubter SVG-Inhalt in: {name}')
        for attribut, wert in element.attrib.items():
            attribut_name = attribut.rsplit('}', 1)[-1].lower()
            wert_klein = str(wert).strip().lower()
            if (attribut_name.startswith('on') or attribut_name in {'href', 'src'} or
                    'javascript:' in wert_klein or 'data:text/html' in wert_klein or
                    'http://' in wert_klein or 'https://' in wert_klein or wert_klein.startswith('//')):
                raise ValueError(f'Externe oder aktive SVG-Inhalte sind nicht erlaubt: {name}')


def csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


app.jinja_env.globals['csrf_token'] = csrf_token


@app.errorhandler(RequestEntityTooLarge)
def upload_zu_gross(_error):
    return jsonify({
        'success': False,
        'error': 'Die Datei ist zu groß. Backups dürfen maximal 10 MB groß sein.'
    }), 413


def erwartet_json_antwort():
    return request.path in {
        '/neues_mitglied', '/edit_mitglied', '/erledige_aufgabe', '/edit_historie',
        '/gutschein_einloesen', '/abhaken_gutschein', '/change_password', '/reset_app',
        '/upload_backup'
    }


@app.errorhandler(400)
def ungueltige_anfrage(error):
    nachricht = getattr(error, 'description', None) or 'Die Anfrage war ungültig. Bitte lade die Seite neu und versuche es erneut.'
    if erwartet_json_antwort():
        return jsonify({'success': False, 'error': nachricht}), 400
    return render_template('fehler.html', status=400, titel='Anfrage nicht möglich', nachricht=nachricht), 400


@app.errorhandler(404)
def seite_nicht_gefunden(_error):
    return render_template(
        'fehler.html', status=404, titel='Seite nicht gefunden',
        nachricht='Diese Seite gibt es leider nicht. Über die Schaltfläche unten kommst du zurück.'
    ), 404


@app.errorhandler(500)
def interner_fehler(_error):
    return render_template(
        'fehler.html', status=500, titel='Das hat nicht geklappt',
        nachricht='Es ist ein unerwarteter Fehler aufgetreten. Bitte versuche es später noch einmal.'
    ), 500


@app.before_request
def https_erfordern():
    if app.testing or request.host.startswith(('127.0.0.1', 'localhost')):
        return None
    if not request.is_secure:
        sichere_url = request.url.replace('http://', 'https://', 1)
        return redirect(sichere_url, code=301)


@app.after_request
def sicherheitsheader(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response


@app.after_request
def erfolgreiche_aenderung_protokollieren(response):
    """Protokolliert erfolgreiche Benutzeränderungen sparsam; Formularinhalte bleiben draußen."""
    if (request.method != 'POST' or response.status_code >= 400 or
            not session.get('account_id') or (request.endpoint or '').startswith('verwaltung')):
        return response
    if response.is_json:
        daten = response.get_json(silent=True) or {}
        if daten.get('success') is False:
            return response
    aktionen = {
        'haushalt_wechseln': 'Haushalt gewechselt',
        'neuer_haushalt': 'Neuen Haushalt erstellt',
        'haushalt_loeschen': 'Haushalt gelöscht',
        'account_loeschen': 'Account gelöscht',
        'setup_app': 'Einrichtung geändert',
        'neues_mitglied': 'Mitglied angelegt',
        'edit_mitglied': 'Mitglied bearbeitet',
        'neue_aufgabe': 'Aufgabe angelegt',
        'edit_aufgabe': 'Aufgabe bearbeitet',
        'aufgabe_archivieren': 'Aufgabe archiviert',
        'erledige_aufgabe': 'Aufgabe erledigt',
        'edit_historie': 'Historie bearbeitet',
        'neuer_gutschein': 'Gutschein angelegt',
        'edit_gutschein': 'Gutschein bearbeitet',
        'gutschein_einloesen': 'Gutschein eingelöst',
        'abhaken_gutschein': 'Gutschein abgeschlossen',
        'change_password': 'Passwort geändert',
        'reset_app': 'Haushaltsdaten zurückgesetzt',
        'upload_backup': 'Haushalts-Backup eingespielt',
    }
    aktion = aktionen.get(request.endpoint)
    if not aktion:
        return response
    sichere_ids = {}
    for feld in ('mitglied_id', 'aufgabe_id', 'historie_id', 'gutschein_id'):
        if request.form.get(feld):
            sichere_ids[feld] = request.form.get(feld)[:40]
    try:
        conn = get_db()
        audit_schreiben(conn, aktion, request.endpoint, details=sichere_ids)
        audit_bereinigen(conn)
        conn.commit()
        conn.close()
    except sqlite3.Error:
        app.logger.exception('Änderungsprotokoll konnte nicht geschrieben werden.')
    return response


@app.after_request
def seitenaufruf_zaehlen(response):
    if request.method != 'GET' or response.status_code != 200 or request.endpoint not in {'login', 'home'}:
        return response
    if request.endpoint == 'home' and session.get('account_name', '').lower() == ADMIN_USERNAME:
        return response
    try:
        conn = get_db()
        conn.execute("""
            INSERT INTO seitenaufrufe (tag, seite, anzahl) VALUES (?, ?, 1)
            ON CONFLICT(tag, seite) DO UPDATE SET anzahl = anzahl + 1
        """, (berlin_jetzt().strftime('%Y-%m-%d'), request.endpoint))
        conn.commit()
        conn.close()
    except sqlite3.Error:
        app.logger.exception('Seitenaufruf konnte nicht gezählt werden.')
    return response


@app.before_request
def wartung_pruefen():
    freie_endpunkte = {'landing', 'wartung', 'wartung_status', 'login', 'register', 'logout', 'robots_txt', 'sitemap_xml', 'static'}
    if request.endpoint in freie_endpunkte or (request.endpoint or '').startswith('verwaltung'):
        return None
    if not wartungsmodus_aktiv():
        return None
    account_id = session.get('account_id')
    if request.endpoint == 'home' and not account_id:
        return None
    if account_id:
        conn = get_db()
        konto = conn.execute("SELECT username, email, gesperrt FROM accounts WHERE id = ?", (account_id,)).fetchone()
        conn.close()
        if konto and not konto['gesperrt'] and (
                (konto['username'] or '').lower() == ADMIN_USERNAME
                or (konto['email'] or '').lower() == LEGACY_ADMIN_EMAIL):
            return None
    return redirect(url_for('wartung'))


@app.before_request
def csrf_schutz():
    if request.method != 'POST':
        return None

    gespeicherter_token = session.get('_csrf_token', '')
    gesendeter_token = request.form.get('_csrf_token', '')
    if not gespeicherter_token or not secrets.compare_digest(gespeicherter_token, gesendeter_token):
        abort(400, description='Ungültige oder abgelaufene Formularanfrage. Bitte lade die Seite neu.')


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        account_id = session.get('account_id')
        if not account_id:
            return redirect(url_for('login'))
        conn = get_db()
        account = conn.execute(
            """SELECT id, username, email, password_hash, haushalt_id, passwortwechsel_noetig, gesperrt,
                      tutorial_aktiv, tutorial_kaempfer, tutorial_aufgabe,
                      tutorial_erledigt, tutorial_bonus
               FROM accounts WHERE id = ?""", (account_id,)
        ).fetchone()
        conn.close()
        if (not account or account['haushalt_id'] is None or account['gesperrt'] or
                not secrets.compare_digest(
                    session.get('password_token', ''), session_passwort_token(account['password_hash'])
                )):
            session.clear()
            return redirect(url_for('login', session_error='Deine Sitzung ist abgelaufen. Bitte melde dich erneut an.'))
        jetzt_timestamp = time.time()
        letzte_nutzung = session.get('letzte_nutzung_am')
        try:
            zu_lange_inaktiv = letzte_nutzung is not None and (
                jetzt_timestamp - float(letzte_nutzung) >= SESSION_INAKTIVITAET_SEKUNDEN
            )
        except (TypeError, ValueError):
            zu_lange_inaktiv = True
        if zu_lange_inaktiv:
            session.clear()
            return redirect(url_for(
                'login', session_error='Du warst länger als 24 Stunden inaktiv. Bitte melde dich erneut an.'
            ))
        session['letzte_nutzung_am'] = jetzt_timestamp
        g.account = account
        if not account['username'] and request.endpoint != 'nutzername_waehlen':
            return redirect(url_for('nutzername_waehlen'))
        if account['passwortwechsel_noetig'] and request.endpoint != 'passwort_erneuern':
            return redirect(url_for('passwort_erneuern'))

        letzte_aktivitaet = session.get('aktivitaet_gespeichert_am', '')
        jetzt = berlin_jetzt()
        try:
            aktivitaet_alt = datetime.strptime(letzte_aktivitaet, '%Y-%m-%d %H:%M:%S').replace(tzinfo=jetzt.tzinfo)
        except (TypeError, ValueError):
            aktivitaet_alt = jetzt - timedelta(days=1)
        if jetzt - aktivitaet_alt >= timedelta(minutes=15):
            conn = get_db()
            conn.execute("UPDATE accounts SET zuletzt_aktiv_am = ? WHERE id = ?",
                         (jetzt.strftime('%Y-%m-%d %H:%M:%S'), account_id))
            conn.commit()
            conn.close()
            session['aktivitaet_gespeichert_am'] = jetzt.strftime('%Y-%m-%d %H:%M:%S')
        return view_func(*args, **kwargs)
    return wrapper


def admin_required(view_func):
    @wraps(view_func)
    @login_required
    def wrapper(*args, **kwargs):
        if not ist_admin():
            abort(404)
        return view_func(*args, **kwargs)
    return wrapper


def current_haushalt_id():
    account = getattr(g, 'account', None)
    if account is not None:
        session['haushalt_id'] = account['haushalt_id']
        return account['haushalt_id']

    account_id = session.get('account_id')
    if not account_id:
        return None

    conn = get_db()
    account = conn.execute(
        "SELECT haushalt_id FROM accounts WHERE id = ?", (account_id,)
    ).fetchone()
    conn.close()

    if not account or account['haushalt_id'] is None:
        session.clear()
        return None

    session['haushalt_id'] = account['haushalt_id']
    return account['haushalt_id']


def tutorial_abschliessen(conn, mitglied_id, zeitpunkt):
    """Markiert den persönlichen Tutorialabschluss und vergibt den Bonus exakt einmal."""
    account_id = session.get('account_id')
    if not account_id:
        return
    conn.execute(
        "UPDATE accounts SET tutorial_erledigt = 1 WHERE id = ? AND tutorial_aktiv = 1",
        (account_id,)
    )
    fortschritt = conn.execute("""
        SELECT tutorial_aktiv, tutorial_kaempfer, tutorial_aufgabe,
               tutorial_erledigt, tutorial_bonus
        FROM accounts WHERE id = ?
    """, (account_id,)).fetchone()
    if not fortschritt or not fortschritt['tutorial_aktiv']:
        return
    if not all((fortschritt['tutorial_kaempfer'], fortschritt['tutorial_aufgabe'], fortschritt['tutorial_erledigt'])):
        return
    if fortschritt['tutorial_bonus']:
        conn.execute("UPDATE accounts SET tutorial_aktiv = 0 WHERE id = ?", (account_id,))
        return
    mitglied = conn.execute(
        "SELECT name FROM mitglieder WHERE id = ? AND haushalt_id = ?",
        (mitglied_id, current_haushalt_id())
    ).fetchone()
    if not mitglied:
        return
    aktualisiert = conn.execute("""
        UPDATE accounts SET tutorial_bonus = 1, tutorial_aktiv = 0
        WHERE id = ? AND tutorial_bonus = 0
    """, (account_id,))
    if aktualisiert.rowcount != 1:
        return
    conn.execute(
        "UPDATE mitglieder SET punkte = punkte + 5 WHERE id = ? AND haushalt_id = ?",
        (mitglied_id, current_haushalt_id())
    )
    conn.execute("""
        INSERT INTO historie
        (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
        VALUES (?, ?, 'Tutorial vollständig abgeschlossen', 5, ?, ?, 'bonus')
    """, (
        current_haushalt_id(), mitglied['name'], zeitpunkt.strftime('%d.%m.%Y %H:%M'),
        zeitpunkt.strftime('%Y-%m-%d')
    ))


def offenen_demo_bonus_gutschreiben(conn, mitglied_id):
    account_id = session.get('account_id')
    konto = conn.execute(
        "SELECT tutorial_bonus_offen FROM accounts WHERE id = ?", (account_id,)
    ).fetchone()
    if not konto or not konto['tutorial_bonus_offen']:
        return
    mitglied = conn.execute(
        "SELECT name FROM mitglieder WHERE id = ? AND haushalt_id = ?",
        (mitglied_id, current_haushalt_id())
    ).fetchone()
    if not mitglied:
        return
    aktualisiert = conn.execute("""
        UPDATE accounts
        SET tutorial_bonus_offen = 0, tutorial_bonus = 1, tutorial_aktiv = 0
        WHERE id = ? AND tutorial_bonus_offen = 1
    """, (account_id,))
    if aktualisiert.rowcount != 1:
        return
    jetzt = berlin_jetzt()
    conn.execute(
        "UPDATE mitglieder SET punkte = punkte + 5 WHERE id = ? AND haushalt_id = ?",
        (mitglied_id, current_haushalt_id())
    )
    conn.execute("""
        INSERT INTO historie
        (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
        VALUES (?, ?, 'Demo-Tutorial vollständig abgeschlossen', 5, ?, ?, 'bonus')
    """, (
        current_haushalt_id(), mitglied['name'], jetzt.strftime('%d.%m.%Y %H:%M'),
        jetzt.strftime('%Y-%m-%d')
    ))


# -----------------------------------------------------------------------------
# DATENBANK-STRUKTUR
# -----------------------------------------------------------------------------
def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS haushalte (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            einladungscode TEXT NOT NULL UNIQUE,
            erstellt_am TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            haushalt_id INTEGER,
            erstellt_am TEXT NOT NULL
        )
    """)
    if not _spalte_existiert(cur, 'accounts', 'haushalt_id'):
        cur.execute("ALTER TABLE accounts ADD COLUMN haushalt_id INTEGER")
    for spalte, definition in (
        ('letzter_login_am', 'TEXT'),
        ('zuletzt_aktiv_am', 'TEXT'),
        ('passwortwechsel_noetig', 'INTEGER NOT NULL DEFAULT 0'),
        ('gesperrt', 'INTEGER NOT NULL DEFAULT 0'),
        ('sperrgrund', "TEXT NOT NULL DEFAULT ''"),
        ('login_fehlversuche', 'INTEGER NOT NULL DEFAULT 0'),
        ('letzter_login_fehlversuch_am', 'TEXT'),
        ('automatisch_gesperrt_am', 'TEXT'),
        ('newsletter_zustimmung', 'INTEGER'),
        ('newsletter_geaendert_am', 'TEXT'),
        ('username', 'TEXT'),
        ('tutorial_aktiv', 'INTEGER NOT NULL DEFAULT 1'),
        ('tutorial_kaempfer', 'INTEGER NOT NULL DEFAULT 0'),
        ('tutorial_aufgabe', 'INTEGER NOT NULL DEFAULT 0'),
        ('tutorial_erledigt', 'INTEGER NOT NULL DEFAULT 0'),
        ('tutorial_bonus', 'INTEGER NOT NULL DEFAULT 0'),
        ('tutorial_bonus_offen', 'INTEGER NOT NULL DEFAULT 0'),
    ):
        if not _spalte_existiert(cur, 'accounts', spalte):
            cur.execute(f"ALTER TABLE accounts ADD COLUMN {spalte} {definition}")
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username_ci ON accounts(lower(username)) WHERE username IS NOT NULL")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_accounts_email_ci ON accounts(lower(email))")
    for alte_email, nutzername in (
        (LEGACY_ADMIN_EMAIL, ADMIN_USERNAME), (LEGACY_DEMO_EMAIL, DEMO_USERNAME)
    ):
        konto = cur.execute(
            "SELECT id FROM accounts WHERE lower(email) = ? AND username IS NULL", (alte_email,)
        ).fetchone()
        if konto:
            cur.execute(
                """UPDATE accounts
                   SET username = ?, email = ?, newsletter_zustimmung = 0,
                       newsletter_geaendert_am = NULL
                   WHERE id = ?""",
                (nutzername, interne_konto_kennung(konto['id']), konto['id'])
            )

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER,
            account_email TEXT NOT NULL DEFAULT '',
            haushalt_id INTEGER,
            aktion TEXT NOT NULL,
            objekt_art TEXT NOT NULL,
            objekt_id TEXT,
            details TEXT NOT NULL DEFAULT '{}',
            erstellt_am TEXT NOT NULL
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_erstellt_am ON audit_log(erstellt_am)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_account_id ON audit_log(account_id)")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_monate (
            monat TEXT NOT NULL,
            aktion TEXT NOT NULL,
            anzahl INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (monat, aktion)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS seitenaufrufe (
            tag TEXT NOT NULL,
            seite TEXT NOT NULL,
            anzahl INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (tag, seite)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS demo_nutzungen (
            token_hash TEXT PRIMARY KEY,
            gestartet_am TEXT NOT NULL,
            endet_am TEXT NOT NULL,
            beendet_am TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS app_einstellungen (
            schluessel TEXT PRIMARY KEY,
            wert TEXT NOT NULL
        )
    """)
    cur.execute("INSERT OR IGNORE INTO app_einstellungen (schluessel, wert) VALUES ('wartungsmodus', '0')")

    if not _spalte_existiert(cur, 'haushalte', 'verwaltungsnummer'):
        cur.execute("ALTER TABLE haushalte ADD COLUMN verwaltungsnummer TEXT")
    cur.execute("UPDATE haushalte SET verwaltungsnummer = 'HH-' || printf('%04d', id) WHERE verwaltungsnummer IS NULL OR verwaltungsnummer = ''")
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_haushalte_verwaltungsnummer ON haushalte(verwaltungsnummer)")
    audit_bereinigen(conn)

    for tabelle, spalten in [
        ('mitglieder', "id INTEGER PRIMARY KEY AUTOINCREMENT, haushalt_id INTEGER NOT NULL, name TEXT NOT NULL, punkte REAL DEFAULT 0, UNIQUE(haushalt_id, name)"),
        ('aufgaben', "id INTEGER PRIMARY KEY AUTOINCREMENT, haushalt_id INTEGER NOT NULL, name TEXT NOT NULL, punkte REAL NOT NULL"),
        ('gutscheine', "id INTEGER PRIMARY KEY AUTOINCREMENT, haushalt_id INTEGER NOT NULL, name TEXT NOT NULL, kosten REAL NOT NULL, erstellt_von TEXT NOT NULL, ziel_person TEXT NOT NULL"),
        ('historie', "id INTEGER PRIMARY KEY AUTOINCREMENT, haushalt_id INTEGER NOT NULL, mitglied_name TEXT NOT NULL, aktion TEXT NOT NULL, punkte_effekt REAL NOT NULL, datum TEXT NOT NULL, nur_datum TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'offen'"),
    ]:
        cur.execute(f"CREATE TABLE IF NOT EXISTS {tabelle} ({spalten})")

        if not _spalte_existiert(cur, tabelle, 'haushalt_id'):
            if _spalte_existiert(cur, tabelle, 'account_id'):
                # Migration von der Zwischenversion (mit account_id statt haushalt_id)
                try:
                    cur.execute(f"ALTER TABLE {tabelle} RENAME COLUMN account_id TO haushalt_id")
                except sqlite3.OperationalError:
                    pass
            else:
                # Migration von der allerersten Version (ganz ohne Mandanten-Spalte)
                cur.execute(f"ALTER TABLE {tabelle} ADD COLUMN haushalt_id INTEGER")

        if _spalte_existiert(cur, tabelle, 'passwort'):
            # sehr alte Version mit Passwort-Spalte pro Mitglied: sauber ohne sie neu aufbauen
            cur.execute(f"ALTER TABLE {tabelle} RENAME TO {tabelle}_alt")
            cur.execute(f"CREATE TABLE {tabelle} ({spalten})")
            try:
                cur.execute(f"INSERT INTO {tabelle} (id, haushalt_id, name, punkte) "
                            f"SELECT id, haushalt_id, name, punkte FROM {tabelle}_alt")
            except sqlite3.OperationalError:
                pass
            cur.execute(f"DROP TABLE {tabelle}_alt")

    if not _spalte_existiert(cur, 'aufgaben', 'aktiv'):
        cur.execute("ALTER TABLE aufgaben ADD COLUMN aktiv INTEGER NOT NULL DEFAULT 1")

    conn.commit()

    # Ganz alte Datenzeilen ohne jegliche Haushalts-Zuordnung (haushalt_id IS NULL):
    # einem frischen Migrations-Haushalt zuweisen und den Einladungscode ausgeben,
    # damit man sich damit registrieren/anmelden und die alten Daten wiedersehen kann.
    verwaiste = cur.execute("SELECT COUNT(*) as c FROM mitglieder WHERE haushalt_id IS NULL").fetchone()['c']
    if verwaiste > 0:
        migrations_code = neuer_einladungscode(cur)
        cur.execute(
            "INSERT INTO haushalte (einladungscode, erstellt_am) VALUES (?, ?)",
            (migrations_code, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        migrations_haushalt_id = cur.lastrowid
        for tabelle in ('mitglieder', 'aufgaben', 'gutscheine', 'historie'):
            cur.execute(
                f"UPDATE {tabelle} SET haushalt_id = ? WHERE haushalt_id IS NULL",
                (migrations_haushalt_id,)
            )
        conn.commit()
        print("=" * 70)
        print("ALTE DATEN GEFUNDEN UND GERETTET!")
        print(f"Einladungscode fuer deine alten Kaempfer/Aufgaben: {migrations_code}")
        print("Registriere dich neu (oder logge dich ein) und waehle bei der")
        print("Registrierung 'Haushalt beitreten' mit genau diesem Code,")
        print("um deine alten Daten wiederzusehen.")
        print("=" * 70)

    # Migration: jeder Account, der noch keinem Haushalt zugeordnet ist, bekommt
    # einen eigenen neuen Haushalt. Alte Datenzeilen (die frueher direkt an die
    # account_id gebunden waren) werden auf diesen neuen Haushalt umgehaengt.
    accounts_ohne_haushalt = cur.execute(
        "SELECT id FROM accounts WHERE haushalt_id IS NULL"
    ).fetchall()

    for row in accounts_ohne_haushalt:
        alte_account_id = row['id']
        code = neuer_einladungscode(cur)
        cur.execute(
            "INSERT INTO haushalte (einladungscode, erstellt_am) VALUES (?, ?)",
            (code, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        neuer_haushalt_id = cur.lastrowid

        cur.execute("UPDATE accounts SET haushalt_id = ? WHERE id = ?", (neuer_haushalt_id, alte_account_id))
        for tabelle in ('mitglieder', 'aufgaben', 'gutscheine', 'historie'):
            cur.execute(
                f"UPDATE {tabelle} SET haushalt_id = ? WHERE haushalt_id = ?",
                (neuer_haushalt_id, alte_account_id)
            )

    conn.commit()
    cur.close()
    conn.close()


try:
    init_db()
except Exception as e:
    print(f"Konnte Datenbank nicht initialisieren: {e}")


# -----------------------------------------------------------------------------
# DATEN-ZUGRIFF (immer auf den Haushalt beschraenkt, nicht auf den einzelnen Login)
# -----------------------------------------------------------------------------
def get_mitglieder(haushalt_id=None, conn=None):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    rows = db.execute(
        "SELECT id, name, punkte FROM mitglieder WHERE haushalt_id = ? ORDER BY punkte DESC, name ASC",
        (hh,)
    ).fetchall()
    if eigene_verbindung:
        db.close()
    return rows


def get_aufgaben(haushalt_id=None, conn=None, sortierung='name_auf'):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    sortierungen = {
        'name_auf': 'name COLLATE NOCASE ASC, id ASC',
        'name_ab': 'name COLLATE NOCASE DESC, id DESC',
        'punkte_hoch': 'punkte ASC, name COLLATE NOCASE ASC',
        'punkte_runter': 'punkte DESC, name COLLATE NOCASE ASC',
    }
    order_by = sortierungen.get(sortierung, sortierungen['name_auf'])
    rows = db.execute(
        f"SELECT id, name, punkte FROM aufgaben WHERE haushalt_id = ? AND aktiv = 1 ORDER BY {order_by}",
        (hh,)
    ).fetchall()
    if eigene_verbindung:
        db.close()
    return rows


def get_gutscheine(haushalt_id=None, conn=None):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    rows = db.execute(
        "SELECT id, name, kosten, erstellt_von, ziel_person FROM gutscheine WHERE haushalt_id = ? ORDER BY name ASC",
        (hh,)
    ).fetchall()
    if eigene_verbindung:
        db.close()
    return rows


def get_historie(haushalt_id=None, conn=None, datum='', wer='', suche='', seite=1, pro_seite=20):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    bedingungen = ['haushalt_id = ?']
    parameter = [hh]
    if datum:
        bedingungen.append('nur_datum = ?')
        parameter.append(datum)
    if wer:
        bedingungen.append('mitglied_name = ?')
        parameter.append(wer)
    if suche:
        bedingungen.append('aktion LIKE ?')
        parameter.append(f'%{suche}%')

    where_sql = ' AND '.join(bedingungen)
    gesamt = db.execute(
        f"SELECT COUNT(*) FROM historie WHERE {where_sql}", parameter
    ).fetchone()[0]
    seiten = max(1, math.ceil(gesamt / pro_seite))
    seite = min(max(1, seite), seiten)
    offset = (seite - 1) * pro_seite
    rows = db.execute(f"""
        SELECT id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status
        FROM historie WHERE {where_sql} ORDER BY id DESC LIMIT ? OFFSET ?
    """, (*parameter, pro_seite, offset)).fetchall()
    if eigene_verbindung:
        db.close()
    historie = []
    for row in rows:
        eintrag = dict(row)
        try:
            eintrag['datum_eingabe'] = datetime.strptime(
                row['datum'], '%d.%m.%Y %H:%M'
            ).strftime('%Y-%m-%dT%H:%M')
        except (TypeError, ValueError):
            eintrag['datum_eingabe'] = ''
        historie.append(eintrag)
    return historie, gesamt, seite, seiten


def get_offene_gutscheine(haushalt_id=None, conn=None):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    rows = db.execute("""
        SELECT id, mitglied_name, aktion, datum
        FROM historie
        WHERE haushalt_id = ? AND status = 'eingeloest'
        ORDER BY id DESC
    """, (hh,)).fetchall()
    if eigene_verbindung:
        db.close()
    return rows


def get_chart_daten(haushalt_id=None, conn=None):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    rows = db.execute("""
        SELECT mitglied_name, SUM(punkte_effekt) as summe
        FROM historie
        WHERE haushalt_id = ? AND punkte_effekt > 0
        GROUP BY mitglied_name
        ORDER BY summe DESC
    """, (hh,)).fetchall()
    if eigene_verbindung:
        db.close()
    return [{'name': r['mitglied_name'], 'summe': r['summe']} for r in rows]


def get_einladungscode(haushalt_id=None, conn=None):
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    row = db.execute(
        "SELECT einladungscode FROM haushalte WHERE id = ?", (hh,)
    ).fetchone()
    if eigene_verbindung:
        db.close()
    return row['einladungscode'] if row else ''


def get_haushalt_mitglieder_accounts(haushalt_id=None, conn=None):
    """Alle sichtbaren Kontonamen des aktuellen Haushalts."""
    eigene_verbindung = conn is None
    db = conn or get_db()
    hh = haushalt_id if haushalt_id is not None else current_haushalt_id()
    rows = db.execute(
        "SELECT COALESCE(username, 'Umstellung noch offen') AS kontoname FROM accounts WHERE haushalt_id = ? ORDER BY username COLLATE NOCASE",
        (hh,)
    ).fetchall()
    if eigene_verbindung:
        db.close()
    return [r['kontoname'] for r in rows]


# -----------------------------------------------------------------------------
# LOGIN / REGISTRIERUNG
# -----------------------------------------------------------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    wartung_aktiv = wartungsmodus_aktiv()
    if request.method == 'GET':
        return render_template('register.html', error=None, wartung_aktiv=wartung_aktiv)

    if wartung_aktiv:
        return render_template(
            'register.html',
            error='Wegen aktueller Wartungsarbeiten ist eine Registrierung momentan nicht möglich. Bitte versuche es später noch einmal.',
            wartung_aktiv=True
        )

    username = nutzername_normalisieren(request.form.get('username'))
    passwort = request.form.get('passwort', '')
    passwort_wiederholen = request.form.get('passwort_wiederholen', '')
    einladungscode = request.form.get('einladungscode', '').strip().upper()

    username_problem = nutzername_fehler(username)
    if username_problem:
        return render_template('register.html', error=username_problem, wartung_aktiv=wartung_aktiv)
    regel_fehler = passwort_fehler(passwort)
    if regel_fehler:
        return render_template('register.html', error=regel_fehler)
    if passwort != passwort_wiederholen:
        return render_template('register.html', error='Die Passwörter stimmen nicht überein.')

    conn = get_db()
    cur = conn.cursor()

    if einladungscode:
        haushalt = cur.execute(
            "SELECT id FROM haushalte WHERE einladungscode = ?", (einladungscode,)
        ).fetchone()
        if not haushalt:
            conn.close()
            return render_template('register.html', error='Dieser Einladungscode wurde nicht gefunden.')
        haushalt_id = haushalt['id']
    else:
        code = neuer_einladungscode(cur)
        cur.execute(
            "INSERT INTO haushalte (einladungscode, erstellt_am) VALUES (?, ?)",
            (code, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        haushalt_id = cur.lastrowid

    demo_fortschritt = session.get('demo_tutorial_fortschritt', {}) if session.get('demo_token') else {}
    tutorial_kaempfer = int(bool(demo_fortschritt.get('member')))
    tutorial_aufgabe = int(bool(demo_fortschritt.get('task')))
    tutorial_erledigt = int(bool(demo_fortschritt.get('complete')))
    demo_tutorial_fertig = int(all((tutorial_kaempfer, tutorial_aufgabe, tutorial_erledigt)))
    password_hash = generate_password_hash(passwort)
    try:
        cur.execute(
            """INSERT INTO accounts
               (email, username, password_hash, haushalt_id, erstellt_am, tutorial_aktiv,
                tutorial_kaempfer, tutorial_aufgabe, tutorial_erledigt, tutorial_bonus_offen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                interne_konto_kennung(), username, password_hash, haushalt_id,
                datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                0 if demo_tutorial_fertig else 1, tutorial_kaempfer, tutorial_aufgabe,
                tutorial_erledigt, demo_tutorial_fertig
            )
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return render_template('register.html', error=f'Der Nutzername "{username}" ist bereits vergeben.', wartung_aktiv=wartung_aktiv)

    account_id = cur.lastrowid
    conn.close()

    session_anmelden(account_id, username, haushalt_id, password_hash)
    return redirect(url_for('einrichtung'))


@app.route('/demo-starten', methods=['POST'])
def demo_starten():
    if wartungsmodus_aktiv():
        return redirect(url_for(
            'login', session_error='Wegen aktueller Wartungsarbeiten ist die Gast-Demo momentan nicht verfügbar.'
        ))
    jetzt_dt = berlin_jetzt()
    endet_dt = jetzt_dt + timedelta(hours=24)
    demo_token = secrets.token_urlsafe(24)
    token_hash = hashlib.sha256(demo_token.encode('utf-8')).hexdigest()
    conn = get_db()
    conn.execute("DELETE FROM demo_nutzungen WHERE endet_am < ?",
                 ((jetzt_dt - timedelta(days=90)).strftime('%Y-%m-%d %H:%M:%S'),))
    conn.execute("""
        INSERT INTO demo_nutzungen (token_hash, gestartet_am, endet_am)
        VALUES (?, ?, ?)
    """, (
        token_hash, jetzt_dt.strftime('%Y-%m-%d %H:%M:%S'),
        endet_dt.strftime('%Y-%m-%d %H:%M:%S')
    ))
    conn.commit()
    conn.close()
    session['demo_token'] = demo_token
    session['demo_endet_am'] = endet_dt.timestamp()
    session['demo_tutorial_fortschritt'] = {'member': False, 'task': False, 'complete': False}
    return render_template('demo.html', demo_endet_am=int(endet_dt.timestamp()), demo_neu=True)


@app.route('/demo-tutorial-schritt', methods=['POST'])
def demo_tutorial_schritt():
    if not session.get('demo_token') or session.get('demo_endet_am', 0) <= time.time():
        return jsonify({'success': False}), 403
    aktion = request.form.get('aktion', '')
    reihenfolge = ('member', 'task', 'complete')
    fortschritt = session.get('demo_tutorial_fortschritt', {
        'member': False, 'task': False, 'complete': False
    })
    naechster = next((name for name in reihenfolge if not fortschritt.get(name)), None)
    if aktion != naechster:
        return jsonify({'success': False}), 400
    fortschritt[aktion] = True
    session['demo_tutorial_fortschritt'] = fortschritt
    session.modified = True
    return jsonify({'success': True, 'fertig': all(fortschritt.values())})


@app.route('/demo')
def demo_ansicht():
    endet_am = session.get('demo_endet_am', 0)
    if not session.get('demo_token') or endet_am <= time.time():
        return redirect(url_for('login', session_error='Die Gast-Demo ist beendet. Du kannst jederzeit eine neue starten.'))
    return render_template('demo.html', demo_endet_am=int(endet_am), demo_neu=False)


@app.route('/demo-beenden', methods=['POST'])
def demo_beenden():
    demo_token = session.pop('demo_token', '')
    session.pop('demo_endet_am', None)
    session.pop('demo_tutorial_fortschritt', None)
    if demo_token:
        conn = get_db()
        conn.execute("""
            UPDATE demo_nutzungen SET beendet_am = COALESCE(beendet_am, ?)
            WHERE token_hash = ?
        """, (
            berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S'),
            hashlib.sha256(demo_token.encode('utf-8')).hexdigest()
        ))
        conn.commit()
        conn.close()
    return redirect(url_for('login', session_error='Die Gast-Demo wurde beendet und die lokalen Demodaten wurden gelöscht.'))


@app.route('/haushalt_wechseln', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def haushalt_wechseln():
    einladungscode = request.form.get('einladungscode', '').strip().upper()
    zielseite = 'einrichtung' if request.form.get('weiter') == 'einrichtung' else 'home'
    if not einladungscode:
        return redirect(url_for(zielseite, haushalt_error='Bitte einen Einladungscode eingeben.'))

    conn = get_db()
    haushalt = conn.execute(
        "SELECT id FROM haushalte WHERE einladungscode = ?", (einladungscode,)
    ).fetchone()
    if not haushalt:
        conn.close()
        return redirect(url_for(zielseite, haushalt_error='Dieser Einladungscode wurde nicht gefunden.'))
    account = conn.execute(
        "SELECT haushalt_id FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()
    if not account or haushalt['id'] == account['haushalt_id']:
        conn.close()
        return redirect(url_for(zielseite, haushalt_error='Du bist bereits in diesem Haushalt.'))

    conn.execute("UPDATE accounts SET haushalt_id = ? WHERE id = ?", (haushalt['id'], session['account_id']))
    conn.commit()
    conn.close()
    session['haushalt_id'] = haushalt['id']
    return redirect(url_for(zielseite))


@app.route('/neuer_haushalt', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def neuer_haushalt():
    passwort = request.form.get('passwort', '')
    bestaetigt = request.form.get('bestaetigt') == 'ja'
    conn = get_db()
    cur = conn.cursor()
    account = cur.execute(
        "SELECT password_hash FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()
    if not account or not check_password_hash(account['password_hash'], passwort):
        conn.close()
        return redirect(url_for('home', haushalt_error='Das Passwort ist falsch. Es wurde kein neuer Haushalt erstellt.'))
    if not bestaetigt:
        conn.close()
        return redirect(url_for('home', haushalt_error='Bitte bestätige zuerst, dass du den Haushalt wirklich wechseln möchtest.'))

    code = neuer_einladungscode(cur)
    cur.execute(
        "INSERT INTO haushalte (einladungscode, erstellt_am) VALUES (?, ?)",
        (code, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    )
    neuer_haushalt_id = cur.lastrowid
    cur.execute("UPDATE accounts SET haushalt_id = ? WHERE id = ?", (neuer_haushalt_id, session['account_id']))
    conn.commit()
    conn.close()
    session['haushalt_id'] = neuer_haushalt_id
    return redirect(url_for('einrichtung'))


@app.route('/haushalt_loeschen', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def haushalt_loeschen():
    passwort = request.form.get('passwort', '')
    bestaetigt = request.form.get('bestaetigt') == 'ja'
    hh = current_haushalt_id()
    conn = get_db()
    account = conn.execute(
        "SELECT password_hash, haushalt_id FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()

    if not account or account['haushalt_id'] != hh or not check_password_hash(account['password_hash'], passwort):
        conn.close()
        return redirect(url_for('home', haushalt_error='Das Passwort ist falsch. Der Haushalt wurde nicht gelöscht.'))
    if not bestaetigt:
        conn.close()
        return redirect(url_for('home', haushalt_error='Bitte bestätige zuerst, dass der Haushalt endgültig gelöscht werden soll.'))

    account_anzahl = conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE haushalt_id = ?", (hh,)
    ).fetchone()[0]
    if account_anzahl > 1:
        conn.close()
        return redirect(url_for(
            'home',
            haushalt_error='Der Haushalt ist mit weiteren Accounts verbunden und kann deshalb nicht von einer einzelnen Person gelöscht werden.'
        ))

    try:
        cur = conn.cursor()
        code = neuer_einladungscode(cur)
        cur.execute(
            "INSERT INTO haushalte (einladungscode, erstellt_am) VALUES (?, ?)",
            (code, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        neuer_haushalt_id = cur.lastrowid
        cur.execute(
            "UPDATE accounts SET haushalt_id = ? WHERE id = ? AND haushalt_id = ?",
            (neuer_haushalt_id, session['account_id'], hh)
        )
        for tabelle in ('mitglieder', 'aufgaben', 'gutscheine', 'historie'):
            cur.execute(f"DELETE FROM {tabelle} WHERE haushalt_id = ?", (hh,))
        cur.execute("DELETE FROM haushalte WHERE id = ?", (hh,))
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        conn.close()
        return redirect(url_for('home', haushalt_error='Der Haushalt konnte nicht gelöscht werden.'))

    conn.close()
    session['haushalt_id'] = neuer_haushalt_id
    return redirect(url_for('einrichtung'))


@app.route('/account_loeschen', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def account_loeschen():
    passwort = request.form.get('passwort', '')
    conn = get_db()
    account = conn.execute("SELECT password_hash FROM accounts WHERE id = ?", (session['account_id'],)).fetchone()
    if not account or not check_password_hash(account['password_hash'], passwort):
        conn.close()
        return redirect(url_for('home', haushalt_error='Das Passwort ist falsch. Der Account wurde nicht gelöscht.'))

    conn.execute("DELETE FROM accounts WHERE id = ?", (session['account_id'],))
    conn.commit()
    conn.close()
    session.clear()
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    wartung_aktiv = wartungsmodus_aktiv()
    if request.method == 'GET':
        return render_template(
            'login.html', error=request.args.get('session_error'), wartung_aktiv=wartung_aktiv
        )

    kennung = request.form.get('kennung', '').strip().lower()
    passwort = request.form.get('passwort', '')

    if wartung_aktiv and kennung not in {ADMIN_USERNAME, LEGACY_ADMIN_EMAIL}:
        return render_template(
            'login.html',
            error='Wegen aktueller Wartungsarbeiten ist eine Anmeldung momentan nicht möglich. Bitte versuche es später noch einmal.',
            wartung_aktiv=True
        )

    conn = get_db()
    account = conn.execute(
        """SELECT id, username, email, password_hash, haushalt_id, passwortwechsel_noetig, gesperrt,
                  sperrgrund, login_fehlversuche
           FROM accounts
           WHERE lower(username) = ? OR (username IS NULL AND lower(email) = ?)""", (kennung, kennung)
    ).fetchone()

    if not account or not check_password_hash(account['password_hash'], passwort):
        fehlermeldung = 'Nutzername beziehungsweise bisherige E-Mail-Adresse oder Passwort ist falsch.'
        kontoname = (account['username'] or account['email']).lower() if account else ''
        if account and kontoname not in {ADMIN_USERNAME, DEMO_USERNAME, LEGACY_ADMIN_EMAIL, LEGACY_DEMO_EMAIL} and not account['gesperrt']:
            fehlversuche = account['login_fehlversuche'] + 1
            jetzt = berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S')
            if fehlversuche >= MAX_LOGIN_FEHLVERSUCHE:
                sperrgrund = 'Automatisch nach zu vielen fehlgeschlagenen Anmeldeversuchen gesperrt.'
                conn.execute("""
                    UPDATE accounts
                    SET login_fehlversuche = ?, letzter_login_fehlversuch_am = ?,
                        gesperrt = 1, sperrgrund = ?, automatisch_gesperrt_am = ?
                    WHERE id = ?
                """, (fehlversuche, jetzt, sperrgrund, jetzt, account['id']))
                audit_schreiben(
                    conn, 'Account nach fehlgeschlagenen Logins automatisch gesperrt',
                    'account', account['id'], {'fehlversuche': fehlversuche},
                    account_id=account['id'], account_email=account['username'] or 'Umstellung offen',
                    haushalt_id=account['haushalt_id']
                )
                fehlermeldung = (
                    'Das Konto wurde nach zu vielen falschen Anmeldeversuchen gesperrt. '
                    'Bitte melde dich beim Administrator.'
                )
            else:
                conn.execute("""
                    UPDATE accounts
                    SET login_fehlversuche = ?, letzter_login_fehlversuch_am = ?
                    WHERE id = ?
                """, (fehlversuche, jetzt, account['id']))
                verbleibend = MAX_LOGIN_FEHLVERSUCHE - fehlversuche
                wort = 'Versuch' if verbleibend == 1 else 'Versuche'
                fehlermeldung += f' Noch {verbleibend} {wort} bis zur Kontosperre.'
            conn.commit()
        conn.close()
        return render_template(
            'login.html', error=fehlermeldung, wartung_aktiv=wartung_aktiv
        )
    if account['gesperrt']:
        grund = account['sperrgrund'].strip()
        conn.close()
        nachricht = 'Dieses Benutzerkonto wurde vorübergehend gesperrt.'
        if grund:
            nachricht += f' Grund: {grund}'
        return render_template('login.html', error=nachricht, wartung_aktiv=wartung_aktiv)

    jetzt = berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S')
    conn.execute(
        """UPDATE accounts
           SET letzter_login_am = ?, zuletzt_aktiv_am = ?, login_fehlversuche = 0,
               letzter_login_fehlversuch_am = NULL
           WHERE id = ?""",
        (jetzt, jetzt, account['id'])
    )
    conn.commit()
    conn.close()
    kontoname = account['username'] or account['email']
    session_anmelden(account['id'], kontoname, account['haushalt_id'], account['password_hash'])
    session['aktivitaet_gespeichert_am'] = jetzt
    if account['passwortwechsel_noetig']:
        return redirect(url_for('passwort_erneuern'))
    if (account['username'] or '').lower() == ADMIN_USERNAME and wartungsmodus_aktiv():
        return redirect(url_for('verwaltung'))
    return redirect(url_for('home'))


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/nutzername-waehlen', methods=['GET', 'POST'])
@login_required
def nutzername_waehlen():
    if g.account['username']:
        return redirect(url_for('home'))
    if request.method == 'GET':
        return render_template('nutzername_waehlen.html', error=None)
    username = nutzername_normalisieren(request.form.get('username'))
    problem = nutzername_fehler(username)
    if problem:
        return render_template('nutzername_waehlen.html', error=problem)
    conn = get_db()
    try:
        conn.execute("""
            UPDATE accounts
            SET username = ?, email = ?, newsletter_zustimmung = 0,
                newsletter_geaendert_am = NULL
            WHERE id = ? AND username IS NULL
        """, (username, interne_konto_kennung(session['account_id']), session['account_id']))
        audit_schreiben(
            conn, 'E-Mail-Adresse gelöscht und Nutzername festgelegt', 'account',
            session['account_id'], {'nutzername': username}, account_email=username
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        return render_template('nutzername_waehlen.html', error='Dieser Nutzername ist bereits vergeben.')
    conn.close()
    session['account_name'] = username
    session['account_email'] = username
    return redirect(url_for('home'))


@app.route('/wartung')
def wartung():
    if not wartungsmodus_aktiv():
        return redirect(url_for('home'))
    return render_template('wartung.html')


@app.route('/wartung-status')
def wartung_status():
    aktiv = wartungsmodus_aktiv()
    admin_ist_angemeldet = session.get('account_name', '').lower() == ADMIN_USERNAME
    response = jsonify({
        'aktiv': aktiv,
        'zugriff_gesperrt': aktiv and not admin_ist_angemeldet
    })
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/sitzung-status')
def sitzung_status():
    account_id = session.get('account_id')
    letzte_nutzung = session.get('letzte_nutzung_am')
    if not account_id or letzte_nutzung is None:
        response = jsonify({'angemeldet': False, 'restsekunden': 0})
        response.headers['Cache-Control'] = 'no-store'
        return response
    try:
        restsekunden = max(0, int(SESSION_INAKTIVITAET_SEKUNDEN - (time.time() - float(letzte_nutzung))))
    except (TypeError, ValueError):
        restsekunden = 0
    if restsekunden <= 0:
        session.clear()
        response = jsonify({'angemeldet': False, 'restsekunden': 0})
    else:
        response = jsonify({'angemeldet': True, 'restsekunden': restsekunden})
    response.headers['Cache-Control'] = 'no-store'
    return response


@app.route('/passwort-erneuern', methods=['GET', 'POST'])
@login_required
@demo_nicht_erlaubt
def passwort_erneuern():
    if request.method == 'GET':
        return render_template('passwort_erneuern.html', error=None)

    neues_pw = request.form.get('neues_passwort', '')
    wiederholung = request.form.get('passwort_wiederholen', '')
    regel_fehler = passwort_fehler(neues_pw)
    if regel_fehler:
        return render_template('passwort_erneuern.html', error=regel_fehler)
    if neues_pw != wiederholung:
        return render_template('passwort_erneuern.html', error='Die Passwörter stimmen nicht überein.')

    neuer_hash = generate_password_hash(neues_pw)
    conn = get_db()
    conn.execute(
        "UPDATE accounts SET password_hash = ?, passwortwechsel_noetig = 0 WHERE id = ?",
        (neuer_hash, session['account_id'])
    )
    audit_schreiben(conn, 'Passwort nach Zurücksetzung geändert', 'account', session['account_id'])
    conn.commit()
    conn.close()
    session['password_token'] = session_passwort_token(neuer_hash)
    return redirect(url_for('home'))


# -----------------------------------------------------------------------------
# ADMINISTRATION: ausschließlich das fest hinterlegte Administratorkonto
# -----------------------------------------------------------------------------
@app.route(f'/{ADMIN_PATH}')
@admin_required
def verwaltung():
    conn = get_db()
    audit_bereinigen(conn)
    conn.commit()
    online_grenze = (berlin_jetzt() - timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S')
    accounts = conn.execute("""
        SELECT a.id, a.username, a.haushalt_id, a.erstellt_am, a.letzter_login_am,
               a.zuletzt_aktiv_am, a.passwortwechsel_noetig, a.gesperrt, a.sperrgrund,
               a.login_fehlversuche, a.letzter_login_fehlversuch_am, a.automatisch_gesperrt_am,
               h.einladungscode, h.verwaltungsnummer,
               CASE WHEN a.zuletzt_aktiv_am >= ? THEN 1 ELSE 0 END AS ist_online
        FROM accounts a LEFT JOIN haushalte h ON h.id = a.haushalt_id
        ORDER BY a.username IS NULL DESC, a.username COLLATE NOCASE
    """, (online_grenze,)).fetchall()
    haushalte = conn.execute("""
        SELECT h.id, h.einladungscode, h.verwaltungsnummer, h.erstellt_am,
               COUNT(DISTINCT a.id) AS accounts,
               COUNT(DISTINCT m.id) AS mitglieder
        FROM haushalte h
        LEFT JOIN accounts a ON a.haushalt_id = h.id
        LEFT JOIN mitglieder m ON m.haushalt_id = h.id
        GROUP BY h.id ORDER BY h.id
    """).fetchall()
    audit = conn.execute("""
        SELECT id, account_email, haushalt_id, aktion, objekt_art, objekt_id, details, erstellt_am
        FROM audit_log ORDER BY id DESC LIMIT 200
    """).fetchall()
    alte_statistik = conn.execute("""
        SELECT monat, aktion, anzahl FROM audit_monate ORDER BY monat DESC, aktion LIMIT 200
    """).fetchall()
    seitenaufrufe = conn.execute("""
        SELECT tag, seite, anzahl FROM seitenaufrufe ORDER BY tag DESC, seite LIMIT 180
    """).fetchall()
    jetzt_text = berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S')
    demo_statistik = conn.execute("""
        SELECT substr(gestartet_am, 1, 10) AS tag,
               COUNT(*) AS gestartet,
               SUM(CASE WHEN beendet_am IS NOT NULL OR endet_am <= ? THEN 1 ELSE 0 END) AS beendet,
               SUM(CASE WHEN beendet_am IS NULL AND endet_am > ? THEN 1 ELSE 0 END) AS aktiv
        FROM demo_nutzungen
        GROUP BY substr(gestartet_am, 1, 10)
        ORDER BY tag DESC LIMIT 90
    """, (jetzt_text, jetzt_text)).fetchall()
    automatisch_gesperrte_konten = [
        account for account in accounts if account['gesperrt'] and account['automatisch_gesperrt_am']
    ]
    wartung_aktiv = einstellung_lesen(conn, 'wartungsmodus', '0') == '1'
    conn.close()
    return render_template(
        'verwaltung.html', accounts=accounts, haushalte=haushalte, audit=audit,
        temp_passwort=session.pop('admin_temp_passwort', None), meldung=request.args.get('meldung'),
        aufbewahrung=AUDIT_AUFBEWAHRUNG_TAGE, alte_statistik=alte_statistik,
        seitenaufrufe=seitenaufrufe, wartung_aktiv=wartung_aktiv,
        demo_statistik=demo_statistik,
        auto_reload=request.args.get('auto_reload') == '1',
        auto_reload_eingerichtet=bool(PYTHONANYWHERE_API_TOKEN),
        app_start_token=APP_START_TOKEN,
        online_anzahl=sum(account['ist_online'] for account in accounts),
        automatisch_gesperrte_konten=automatisch_gesperrte_konten,
        max_login_fehlversuche=MAX_LOGIN_FEHLVERSUCHE
    )


@app.route(f'/{ADMIN_PATH}/account', methods=['POST'])
@admin_required
def verwaltung_account():
    try:
        account_id = int(request.form.get('account_id', ''))
    except ValueError:
        abort(400, description='Ungültiger Account.')
    neuer_name = nutzername_normalisieren(request.form.get('username'))
    problem = nutzername_fehler(neuer_name, admin_erlaubt=True, demo_erlaubt=True)
    if problem:
        return redirect(url_for('verwaltung', meldung=problem))

    conn = get_db()
    alt = conn.execute("SELECT username FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not alt:
        conn.close()
        abort(404)
    if (alt['username'] or '').lower() == ADMIN_USERNAME and neuer_name != ADMIN_USERNAME:
        conn.close()
        return redirect(url_for(
            'verwaltung', meldung='Der festgelegte Admin-Nutzername kann hier nicht geändert werden.'
        ))
    try:
        if alt['username'] is None:
            conn.execute(
                """UPDATE accounts
                   SET username = ?, email = ?, newsletter_zustimmung = 0,
                       newsletter_geaendert_am = NULL
                   WHERE id = ?""",
                (neuer_name, interne_konto_kennung(account_id), account_id)
            )
        else:
            conn.execute("UPDATE accounts SET username = ? WHERE id = ?", (neuer_name, account_id))
        audit_schreiben(conn, 'Nutzername durch Admin geändert', 'account', account_id,
                        {'alt': alt['username'], 'neu': neuer_name})
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        return redirect(url_for('verwaltung', meldung='Dieser Nutzername wird bereits verwendet.'))
    conn.close()
    return redirect(url_for('verwaltung', meldung='Account wurde gespeichert.'))


@app.route(f'/{ADMIN_PATH}/account-status', methods=['POST'])
@admin_required
def verwaltung_account_status():
    try:
        account_id = int(request.form.get('account_id', ''))
    except ValueError:
        abort(400, description='Ungültiger Account.')
    soll_gesperrt = request.form.get('aktion') == 'sperren'
    grund = request.form.get('sperrgrund', '').strip()[:200] if soll_gesperrt else ''
    conn = get_db()
    konto = conn.execute("SELECT username, haushalt_id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not konto:
        conn.close()
        abort(404)
    if (konto['username'] or '').lower() == ADMIN_USERNAME:
        conn.close()
        return redirect(url_for('verwaltung', meldung='Das Administratorkonto kann nicht gesperrt werden.'))
    conn.execute("""
        UPDATE accounts
        SET gesperrt = ?, sperrgrund = ?, login_fehlversuche = 0,
            letzter_login_fehlversuch_am = NULL, automatisch_gesperrt_am = NULL
        WHERE id = ?
    """, (1 if soll_gesperrt else 0, grund, account_id))
    audit_schreiben(
        conn, 'Account gesperrt' if soll_gesperrt else 'Account entsperrt',
        'account', account_id, {'account': konto['username'], 'grund': grund} if grund else {'account': konto['username']}
    )
    conn.commit()
    conn.close()
    return redirect(url_for('verwaltung', meldung='Kontostatus wurde geändert.'))


@app.route(f'/{ADMIN_PATH}/account-loeschen', methods=['POST'])
@admin_required
def verwaltung_account_loeschen():
    try:
        account_id = int(request.form.get('account_id', ''))
    except ValueError:
        abort(400, description='Ungültiger Account.')
    if request.form.get('bestaetigung', '').strip().upper() != 'LOESCHEN':
        return redirect(url_for('verwaltung', meldung='Zum Löschen muss LOESCHEN eingegeben werden.'))
    conn = get_db()
    konto = conn.execute("SELECT username, haushalt_id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not konto:
        conn.close()
        abort(404)
    if (konto['username'] or '').lower() == ADMIN_USERNAME:
        conn.close()
        return redirect(url_for('verwaltung', meldung='Das Administratorkonto kann hier nicht gelöscht werden.'))
    audit_schreiben(conn, 'Account durch Admin gelöscht', 'account', account_id,
                    {'account': konto['username'], 'haushalt_id': konto['haushalt_id']})
    conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
    conn.commit()
    conn.close()
    return redirect(url_for('verwaltung', meldung='Das Benutzerkonto wurde gelöscht. Haushaltsdaten bleiben erhalten.'))


@app.route(f'/{ADMIN_PATH}/wartung', methods=['POST'])
@admin_required
def verwaltung_wartung():
    aktiv = request.form.get('aktiv') == '1'
    conn = get_db()
    conn.execute("""
        INSERT INTO app_einstellungen (schluessel, wert) VALUES ('wartungsmodus', ?)
        ON CONFLICT(schluessel) DO UPDATE SET wert = excluded.wert
    """, ('1' if aktiv else '0',))
    audit_schreiben(conn, 'Wartungsmodus eingeschaltet' if aktiv else 'Wartungsmodus ausgeschaltet',
                    'app_einstellung', 'wartungsmodus')
    conn.commit()
    conn.close()
    return redirect(url_for('verwaltung', meldung='Wartungsmodus wurde geändert.'))


@app.route(f'/{ADMIN_PATH}/datenbank-herunterladen')
@admin_required
def verwaltung_datenbank_download():
    quell_db = get_db()
    audit_schreiben(quell_db, 'Vollständige Datenbank heruntergeladen', 'datenbank', 'vollbackup')
    quell_db.commit()
    temp_datei = tempfile.NamedTemporaryFile(prefix='todobattle_vollbackup_', suffix='.db', delete=False)
    temp_path = temp_datei.name
    temp_datei.close()
    try:
        ziel_db = sqlite3.connect(temp_path)
        quell_db.backup(ziel_db)
        ziel_db.close()
        quell_db.close()
        with open(temp_path, 'rb') as datei:
            inhalt = datei.read()
    finally:
        try:
            quell_db.close()
        except sqlite3.Error:
            pass
        if os.path.exists(temp_path):
            os.remove(temp_path)
    return send_file(
        io.BytesIO(inhalt), as_attachment=True,
        download_name=f"todobattle_vollbackup_{berlin_jetzt().strftime('%Y%m%d_%H%M')}.db",
        mimetype='application/vnd.sqlite3'
    )


@app.route(f'/{ADMIN_PATH}/datenbank-einspielen', methods=['POST'])
@admin_required
def verwaltung_datenbank_upload():
    datei = request.files.get('datenbank_datei')
    bestaetigung = request.form.get('bestaetigung', '').strip().upper()
    if not datei or not datei.filename.lower().endswith('.db'):
        return redirect(url_for('verwaltung', meldung='Bitte eine vollständige .db-Sicherungsdatei auswählen.'))
    if bestaetigung != 'EINSPIELEN':
        return redirect(url_for('verwaltung', meldung='Zum Einspielen muss EINSPIELEN eingegeben werden.'))

    temp_datei = tempfile.NamedTemporaryFile(
        prefix='todobattle_admin_import_', suffix='.db', dir=BASE_DIR, delete=False
    )
    temp_path = temp_datei.name
    temp_datei.close()
    datei.save(temp_path)
    quelle = None
    ziel = None
    try:
        with open(temp_path, 'rb') as pruefdatei:
            if pruefdatei.read(16) != b'SQLite format 3\x00':
                raise ValueError('Kein gültiger SQLite-Dateikopf')
        uri = Path(temp_path).resolve().as_uri() + '?mode=ro'
        quelle = sqlite3.connect(uri, uri=True)
        quelle.row_factory = sqlite3.Row
        if quelle.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise ValueError('Integritätsprüfung fehlgeschlagen')

        pflichtschema = {
            'haushalte': {'id', 'einladungscode', 'verwaltungsnummer'},
            'accounts': {
                'id', 'email', 'password_hash', 'haushalt_id', 'gesperrt',
                'passwortwechsel_noetig', 'newsletter_zustimmung', 'newsletter_geaendert_am'
            },
            'mitglieder': {'id', 'haushalt_id', 'name', 'punkte'},
            'aufgaben': {'id', 'haushalt_id', 'name', 'punkte'},
            'gutscheine': {'id', 'haushalt_id', 'name', 'kosten'},
            'historie': {'id', 'haushalt_id', 'aktion', 'datum'},
            'audit_log': {'id', 'account_email', 'aktion', 'erstellt_am'},
            'app_einstellungen': {'schluessel', 'wert'},
        }
        for tabelle, spalten in pflichtschema.items():
            vorhanden = quelle.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tabelle,)
            ).fetchone()
            if not vorhanden:
                raise ValueError(f'Tabelle fehlt: {tabelle}')
            vorhandene_spalten = {row[1] for row in quelle.execute(f'PRAGMA table_info({tabelle})')}
            if not spalten.issubset(vorhandene_spalten):
                raise ValueError(f'Spalten fehlen: {tabelle}')
        backup_account_spalten = {row[1] for row in quelle.execute('PRAGMA table_info(accounts)')}
        if 'username' in backup_account_spalten:
            backup_admin = quelle.execute(
                "SELECT id FROM accounts WHERE lower(username) = ? OR lower(email) = ?",
                (ADMIN_USERNAME, LEGACY_ADMIN_EMAIL)
            ).fetchone()
        else:
            backup_admin = quelle.execute(
                "SELECT id FROM accounts WHERE lower(email) = ?", (LEGACY_ADMIN_EMAIL,)
            ).fetchone()
        if not backup_admin:
            raise ValueError('Administratorkonto fehlt')

        ziel = get_db()
        aktueller_admin = ziel.execute(
            "SELECT password_hash FROM accounts WHERE lower(username) = ?", (ADMIN_USERNAME,)
        ).fetchone()
        if not aktueller_admin:
            raise ValueError('Aktuelles Administratorkonto fehlt')
        aktueller_hash = aktueller_admin['password_hash']
        quelle.backup(ziel)
        import_spalten = {row[1] for row in ziel.execute('PRAGMA table_info(accounts)')}
        if 'username' not in import_spalten:
            ziel.execute("ALTER TABLE accounts ADD COLUMN username TEXT")
        admin_nach_import = ziel.execute(
            "SELECT id, haushalt_id FROM accounts WHERE lower(username) = ? OR lower(email) = ?",
            (ADMIN_USERNAME, LEGACY_ADMIN_EMAIL)
        ).fetchone()
        ziel.execute("""
            UPDATE accounts
            SET username = ?, email = ?, password_hash = ?, gesperrt = 0,
                sperrgrund = '', passwortwechsel_noetig = 0,
                newsletter_zustimmung = 0, newsletter_geaendert_am = NULL
            WHERE id = ?
        """, (
            ADMIN_USERNAME, interne_konto_kennung(admin_nach_import['id']),
            aktueller_hash, admin_nach_import['id']
        ))
        ziel.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username_ci ON accounts(lower(username)) WHERE username IS NOT NULL")
        audit_schreiben(
            ziel, 'Vollständige Datenbank eingespielt', 'datenbank', 'vollbackup',
            account_id=admin_nach_import['id'], account_email=ADMIN_USERNAME,
            haushalt_id=admin_nach_import['haushalt_id']
        )
        ziel.commit()
        session_anmelden(
            admin_nach_import['id'], ADMIN_USERNAME, admin_nach_import['haushalt_id'], aktueller_hash
        )
        meldung = 'Die vollständige Datenbank wurde eingespielt. Dein aktuelles Admin-Passwort blieb erhalten.'
    except (ValueError, sqlite3.Error) as error:
        app.logger.warning('Admin-Datenbankimport abgelehnt: %s', error)
        meldung = 'Import abgelehnt: Die Datei ist beschädigt, unvollständig oder kein kompatibles ToDo-Battle-Vollbackup.'
    finally:
        if quelle is not None:
            quelle.close()
        if ziel is not None:
            ziel.close()
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
    return redirect(url_for('verwaltung', meldung=meldung))


@app.route(f'/{ADMIN_PATH}/update-einspielen', methods=['POST'])
@admin_required
def verwaltung_update_upload():
    datei = request.files.get('update_datei')
    if not datei or not datei.filename.lower().endswith('.zip'):
        return redirect(url_for('verwaltung', meldung='Bitte ein gültiges ToDo-Battle-Update als ZIP auswählen.'))
    if request.form.get('bestaetigung', '').strip().upper() != 'UPDATE':
        return redirect(url_for('verwaltung', meldung='Zum Einspielen muss UPDATE eingegeben werden.'))

    angewendet = []
    update_erfolgreich = False
    with tempfile.TemporaryDirectory(prefix='todobattle_update_', dir=BASE_DIR) as temp_ordner:
        temp_basis = Path(temp_ordner)
        zip_pfad = temp_basis / 'upload.zip'
        staging = temp_basis / 'staging'
        sicherungen = temp_basis / 'sicherungen'
        staging.mkdir()
        sicherungen.mkdir()
        datei.save(zip_pfad)
        try:
            with zipfile.ZipFile(zip_pfad, 'r') as archiv:
                infos = [info for info in archiv.infolist() if not info.is_dir()]
                if not infos or len(infos) > UPDATE_MAX_DATEIEN:
                    raise ValueError('Das ZIP enthält keine oder zu viele Dateien.')
                namen = [info.filename.replace('\\', '/') for info in infos]
                if len(namen) != len(set(namen)):
                    raise ValueError('Das ZIP enthält doppelte Dateinamen.')
                gesamtgroesse = 0
                for info, name in zip(infos, namen):
                    dateityp = (info.external_attr >> 16) & 0o170000
                    if (info.flag_bits & 1) or dateityp == 0o120000 or not update_pfad_erlaubt(name):
                        raise ValueError(f'Nicht erlaubte Datei im Update: {name}')
                    gesamtgroesse += info.file_size
                    if gesamtgroesse > UPDATE_MAX_ENTPACKT:
                        raise ValueError('Das entpackte Update ist zu groß.')
                    ziel = staging.joinpath(*PurePosixPath(name).parts)
                    ziel.parent.mkdir(parents=True, exist_ok=True)
                    with archiv.open(info, 'r') as quelle, open(ziel, 'wb') as ausgabe:
                        shutil.copyfileobj(quelle, ausgabe)

            for name in namen:
                testdatei = staging.joinpath(*PurePosixPath(name).parts)
                if name == 'todo.py':
                    quelltext = testdatei.read_text(encoding='utf-8')
                    compile(quelltext, name, 'exec')
                elif name.startswith('templates/'):
                    app.jinja_env.parse(testdatei.read_text(encoding='utf-8'))
                elif name.endswith('.svg'):
                    update_svg_pruefen(testdatei, name)
                else:
                    testdatei.read_text(encoding='utf-8')

            for name in namen:
                relativ = PurePosixPath(name)
                quelle = staging.joinpath(*relativ.parts)
                ziel = Path(BASE_DIR).joinpath(*relativ.parts)
                sicherung = sicherungen.joinpath(*relativ.parts)
                ziel.parent.mkdir(parents=True, exist_ok=True)
                hatte_original = ziel.exists()
                if hatte_original:
                    sicherung.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ziel, sicherung)
                os.replace(quelle, ziel)
                angewendet.append((ziel, sicherung, hatte_original))

            conn = get_db()
            audit_schreiben(conn, 'Programm-Update eingespielt', 'update', datei.filename,
                            {'dateien': namen})
            conn.commit()
            conn.close()
            meldung = f'Update mit {len(namen)} Datei(en) eingespielt.'
            update_erfolgreich = True
        except (ValueError, OSError, UnicodeError, zipfile.BadZipFile, SyntaxError, TemplateSyntaxError) as error:
            for ziel, sicherung, hatte_original in reversed(angewendet):
                try:
                    if hatte_original and sicherung.exists():
                        shutil.copy2(sicherung, ziel)
                    elif not hatte_original and ziel.exists():
                        os.remove(ziel)
                except OSError:
                    app.logger.exception('Rollback des Programm-Updates fehlgeschlagen: %s', ziel)
            app.logger.warning('Programm-Update abgelehnt: %s', error)
            if isinstance(error, ValueError):
                grund = str(error)
            elif isinstance(error, zipfile.BadZipFile):
                grund = 'Die hochgeladene Datei ist kein lesbares ZIP-Archiv.'
            elif isinstance(error, TemplateSyntaxError):
                grund = f'HTML-Syntaxfehler in {error.name or "einer Vorlage"}, Zeile {error.lineno}.'
            elif isinstance(error, SyntaxError):
                grund = f'Python-Syntaxfehler in {error.filename or "todo.py"}, Zeile {error.lineno or "unbekannt"}.'
            elif isinstance(error, UnicodeError):
                grund = 'Mindestens eine Textdatei ist nicht gültig als UTF-8 gespeichert.'
            else:
                grund = 'Eine Update-Datei konnte nicht sicher verarbeitet werden.'
            meldung = f'Update abgelehnt: {grund} Es wurde nichts übernommen.'
    return redirect(url_for(
        'verwaltung', meldung=meldung,
        auto_reload='1' if update_erfolgreich else None
    ))


@app.route(f'/{ADMIN_PATH}/webapp-neu-laden', methods=['POST'])
@admin_required
def verwaltung_webapp_reload():
    if not PYTHONANYWHERE_API_TOKEN:
        return jsonify({
            'success': False,
            'error': 'Der PythonAnywhere-API-Token ist noch nicht eingerichtet.'
        }), 503
    if requests is None:
        return jsonify({
            'success': False,
            'error': 'Das für den PythonAnywhere-Reload benötigte Modul requests ist nicht verfügbar.'
        }), 503

    benutzer = quote(PYTHONANYWHERE_BENUTZER, safe='')
    domain = quote(PYTHONANYWHERE_DOMAIN, safe='')
    api_url = f'https://www.pythonanywhere.com/api/v0/user/{benutzer}/webapps/{domain}/reload/'
    try:
        antwort = requests.post(
            api_url,
            headers={'Authorization': f'Token {PYTHONANYWHERE_API_TOKEN}'},
            timeout=15
        )
    except requests.RequestException as error:
        app.logger.warning('PythonAnywhere-Reload nicht erreichbar: %s', error)
        return jsonify({
            'success': False,
            'error': 'PythonAnywhere konnte für den automatischen Reload nicht erreicht werden.'
        }), 502

    status = antwort.status_code
    if status != 200:
        try:
            api_fehler = str(antwort.json().get('detail', '')).strip()
        except (ValueError, AttributeError):
            api_fehler = antwort.text.strip()
        api_fehler = api_fehler[:200]
        app.logger.warning('PythonAnywhere-Reload abgelehnt: HTTP %s: %s', status, api_fehler)
        if status == 403 and api_fehler == 'You do not have permission to perform this action.':
            try:
                if not PYTHONANYWHERE_WSGI_DATEI.is_file():
                    raise FileNotFoundError(str(PYTHONANYWHERE_WSGI_DATEI))
                os.utime(PYTHONANYWHERE_WSGI_DATEI, None)
                app.logger.info('PythonAnywhere-Reload lokal über die WSGI-Datei ausgelöst.')
                return jsonify({'success': True, 'reload_weg': 'wsgi'})
            except OSError as error:
                app.logger.warning('Lokaler WSGI-Reload fehlgeschlagen: %s', error)
        fehlertext = f'PythonAnywhere hat den Reload abgelehnt (HTTP {status}).'
        if api_fehler:
            fehlertext += f' Antwort: {api_fehler}'
        return jsonify({
            'success': False,
            'error': fehlertext
        }), 502
    return jsonify({'success': True})


@app.route(f'/{ADMIN_PATH}/webapp-status')
@admin_required
def verwaltung_webapp_status():
    return jsonify({'app_start_token': APP_START_TOKEN})


@app.route(f'/{ADMIN_PATH}/passwort-zuruecksetzen', methods=['POST'])
@admin_required
def verwaltung_passwort_reset():
    try:
        account_id = int(request.form.get('account_id', ''))
    except ValueError:
        abort(400, description='Ungültiger Account.')
    alphabet = string.ascii_letters + string.digits
    temp_passwort = ''.join(secrets.choice(alphabet) for _ in range(14))
    neuer_hash = generate_password_hash(temp_passwort)
    conn = get_db()
    konto = conn.execute("SELECT username, haushalt_id FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not konto:
        conn.close()
        abort(404)
    if (konto['username'] or '').lower() == ADMIN_USERNAME:
        conn.close()
        return redirect(url_for(
            'verwaltung', meldung='Das eigene Admin-Passwort änderst du sicher in der normalen App.'
        ))
    conn.execute(
        """UPDATE accounts
           SET password_hash = ?, passwortwechsel_noetig = 1, gesperrt = 0, sperrgrund = '',
               login_fehlversuche = 0, letzter_login_fehlversuch_am = NULL,
               automatisch_gesperrt_am = NULL
           WHERE id = ?""",
        (neuer_hash, account_id)
    )
    audit_schreiben(conn, 'Passwort durch Admin zurückgesetzt', 'account', account_id,
                    {'account': konto['username']})
    conn.commit()
    conn.close()
    session['admin_temp_passwort'] = temp_passwort
    return redirect(url_for(
        'verwaltung', meldung=f'Übergangspasswort für {konto["username"] or "Umstellung offen"}. Es wird nur jetzt angezeigt.'
    ))


@app.route(f'/{ADMIN_PATH}/datensatz', methods=['POST'])
@admin_required
def verwaltung_datensatz():
    tabelle = request.form.get('tabelle', '')
    erlaubte_felder = {
        'mitglieder': {'name': 'text', 'punkte': 'zahl'},
        'aufgaben': {'name': 'text', 'punkte': 'zahl'},
        'gutscheine': {
            'name': 'text', 'kosten': 'zahl', 'erstellt_von': 'text', 'ziel_person': 'text'
        },
    }
    if tabelle not in erlaubte_felder:
        abort(400, description='Diese Tabelle darf nicht bearbeitet werden.')
    try:
        datensatz_id = int(request.form.get('datensatz_id', ''))
    except ValueError:
        abort(400, description='Ungültiger Datensatz.')

    conn = get_db()
    alt = conn.execute(f"SELECT * FROM {tabelle} WHERE id = ?", (datensatz_id,)).fetchone()
    if not alt:
        conn.close()
        abort(404)
    werte = {}
    for feld, feldtyp in erlaubte_felder[tabelle].items():
        wert = request.form.get(feld, '').strip()
        if feldtyp == 'zahl':
            wert = to_float(wert, float('nan'))
            if not math.isfinite(wert):
                conn.close()
                return redirect(url_for('verwaltung', meldung='Eine Zahl ist ungültig.'))
        elif not wert:
            conn.close()
            return redirect(url_for('verwaltung', meldung='Textfelder dürfen nicht leer sein.'))
        werte[feld] = wert
    set_sql = ', '.join(f'{feld} = ?' for feld in werte)
    try:
        conn.execute(f"UPDATE {tabelle} SET {set_sql} WHERE id = ?", (*werte.values(), datensatz_id))
        audit_schreiben(conn, 'Datensatz durch Admin geändert', tabelle, datensatz_id,
                        {'haushalt_id': alt['haushalt_id'], 'felder': list(werte)})
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        return redirect(url_for('verwaltung', meldung='Die Änderung verletzt eine Datenregel.'))
    conn.close()
    return redirect(url_for('verwaltung', meldung='Datensatz wurde gespeichert.'))


@app.route(f'/{ADMIN_PATH}/haushalt/<int:haushalt_id>')
@admin_required
def verwaltung_haushalt(haushalt_id):
    conn = get_db()
    haushalt = conn.execute("SELECT * FROM haushalte WHERE id = ?", (haushalt_id,)).fetchone()
    if not haushalt:
        conn.close()
        abort(404)
    daten = {
        'mitglieder': conn.execute("SELECT * FROM mitglieder WHERE haushalt_id = ? ORDER BY id", (haushalt_id,)).fetchall(),
        'aufgaben': conn.execute("SELECT * FROM aufgaben WHERE haushalt_id = ? ORDER BY id", (haushalt_id,)).fetchall(),
        'gutscheine': conn.execute("SELECT * FROM gutscheine WHERE haushalt_id = ? ORDER BY id", (haushalt_id,)).fetchall(),
        'historie': conn.execute("SELECT * FROM historie WHERE haushalt_id = ? ORDER BY id DESC LIMIT 100", (haushalt_id,)).fetchall(),
    }
    conn.close()
    return render_template('verwaltung_haushalt.html', haushalt=haushalt, daten=daten)


# -----------------------------------------------------------------------------
# SEITEN
# -----------------------------------------------------------------------------
@app.route('/')
def landing():
    return render_template('startseite.html', wartung_aktiv=wartungsmodus_aktiv())


@app.route('/app')
@login_required
def home():
    hh = current_haushalt_id()
    aufgaben_sortierung = request.args.get('aufgaben_sortierung', 'name_auf')
    if aufgaben_sortierung not in {'name_auf', 'name_ab', 'punkte_hoch', 'punkte_runter'}:
        aufgaben_sortierung = 'name_auf'

    conn = get_db()
    mitglieder = get_mitglieder(hh, conn)
    if not mitglieder:
        conn.close()
        return redirect(url_for('einrichtung'))

    aufgaben = get_aufgaben(hh, conn, aufgaben_sortierung)
    gutscheine = get_gutscheine(hh, conn)
    chart_daten = get_chart_daten(hh, conn)
    einladungscode = get_einladungscode(hh, conn)
    demo_aktiv = ist_demo(g.account)
    tutorial = g.account if not demo_aktiv else None
    conn.close()

    demo_punkte = sum(float(mitglied['punkte']) for mitglied in mitglieder) if demo_aktiv else 0
    demo_belohnungen = [
        {'name': 'Erste Aufgabe geschafft', 'punkte': 5, 'freigeschaltet': demo_punkte >= 5},
        {'name': 'Haushalts-Held', 'punkte': 15, 'freigeschaltet': demo_punkte >= 15},
        {'name': 'Battle-Champion', 'punkte': 30, 'freigeschaltet': demo_punkte >= 30},
    ] if demo_aktiv else []

    return render_template(
        'index.html',
        mitglieder=mitglieder,
        aufgaben=aufgaben,
        gutscheine=gutscheine,
        chart_daten=chart_daten,
        aufgaben_sortierung=aufgaben_sortierung,
        account_email='Gast-Demo' if demo_aktiv else session.get('account_name', ''),
        demo_aktiv=demo_aktiv,
        demo_belohnungen=demo_belohnungen,
        admin_ist_angemeldet=ist_admin(g.account),
        newsletter_zustimmung=0,
        newsletter_entscheidung_offen=False,
        einladungscode='' if demo_aktiv else einladungscode,
        haushalt_error=request.args.get('haushalt_error'),
        tutorial=tutorial
    )


@app.route('/historie')
@login_required
def historie_seite():
    hh = current_haushalt_id()
    verlauf_datum = request.args.get('verlauf_datum') if 'verlauf_datum' in request.args else berlin_jetzt().strftime('%Y-%m-%d')
    verlauf_wer = request.args.get('verlauf_wer', '').strip()
    try:
        verlauf_seite = max(1, int(request.args.get('verlauf_seite', '1')))
    except ValueError:
        verlauf_seite = 1

    conn = get_db()
    mitglieder = get_mitglieder(hh, conn)
    historie, verlauf_gesamt, verlauf_seite, verlauf_seiten = get_historie(
        hh, conn, verlauf_datum, verlauf_wer, '', verlauf_seite, 20
    )
    offene_gutscheine = get_offene_gutscheine(hh, conn)
    conn.close()
    return render_template(
        'historie.html',
        mitglieder=mitglieder,
        historie=historie,
        offene_gutscheine=offene_gutscheine,
        verlauf_datum=verlauf_datum,
        verlauf_wer=verlauf_wer,
        verlauf_seite=verlauf_seite,
        verlauf_seiten=verlauf_seiten,
        verlauf_gesamt=verlauf_gesamt
    )


@app.route('/einrichtung')
@login_required
def einrichtung():
    hh = current_haushalt_id()
    conn = get_db()
    mitglieder = get_mitglieder(hh, conn)
    einladungscode = get_einladungscode(hh, conn)
    haushalt_accounts = get_haushalt_mitglieder_accounts(hh, conn)
    tutorial = g.account if not ist_demo(g.account) else None
    conn.close()
    return render_template(
        'einrichtung.html',
        mitglieder=mitglieder,
        account_email='Gast-Demo' if ist_demo(g.account) else session.get('account_name', ''),
        einladungscode='' if ist_demo(g.account) else einladungscode,
        haushalt_accounts=[] if ist_demo(g.account) else haushalt_accounts,
        demo_aktiv=ist_demo(g.account),
        haushalt_error=request.args.get('haushalt_error'),
        tutorial=tutorial
    )


@app.route('/tutorial-ueberspringen', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def tutorial_ueberspringen():
    conn = get_db()
    conn.execute("UPDATE accounts SET tutorial_aktiv = 0 WHERE id = ?", (session['account_id'],))
    conn.commit()
    conn.close()
    return redirect(request.form.get('weiter') or url_for('home'))


@app.route('/tutorial-starten', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def tutorial_starten():
    conn = get_db()
    conn.execute("""
        UPDATE accounts
        SET tutorial_aktiv = 1, tutorial_kaempfer = 0,
            tutorial_aufgabe = 0, tutorial_erledigt = 0
        WHERE id = ?
    """, (session['account_id'],))
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/robots.txt')
def robots_txt():
    inhalt = """User-agent: *
Disallow:

Sitemap: https://buengi1986.pythonanywhere.com/sitemap.xml
"""
    return app.response_class(inhalt, mimetype='text/plain')


@app.route('/sitemap.xml')
def sitemap_xml():
    inhalt = """<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url>
    <loc>https://buengi1986.pythonanywhere.com/</loc>
    <lastmod>2026-08-31</lastmod>
  </url>
  <url>
    <loc>https://buengi1986.pythonanywhere.com/register</loc>
    <lastmod>2026-08-31</lastmod>
  </url>
</urlset>"""
    return app.response_class(inhalt, mimetype='text/xml')


@app.route('/setup_app', methods=['POST'])
@login_required
def setup_app():
    name = request.form.get('mitglied_name', '').strip()
    if name:
        conn = get_db()
        try:
            erstellt = conn.execute(
                "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, 0)",
                (current_haushalt_id(), name)
            )
            conn.execute("UPDATE accounts SET tutorial_kaempfer = 1 WHERE id = ? AND tutorial_aktiv = 1",
                         (session['account_id'],))
            offenen_demo_bonus_gutschreiben(conn, erstellt.lastrowid)
            conn.commit()
        except sqlite3.IntegrityError:
            conn.rollback()
        conn.close()
    return redirect(url_for('einrichtung'))


# -----------------------------------------------------------------------------
# MITGLIEDER
# -----------------------------------------------------------------------------
@app.route('/neues_mitglied', methods=['POST'])
@login_required
def neues_mitglied():
    name = request.form.get('neuer_name', '').strip()
    if not name:
        return jsonify({'success': False, 'error': 'Name darf nicht leer sein.'})

    conn = get_db()
    try:
        erstellt = conn.execute(
            "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, 0)",
            (current_haushalt_id(), name)
        )
        conn.execute("UPDATE accounts SET tutorial_kaempfer = 1 WHERE id = ? AND tutorial_aktiv = 1",
                     (session['account_id'],))
        offenen_demo_bonus_gutschreiben(conn, erstellt.lastrowid)
        conn.commit()
        result = {'success': True}
    except sqlite3.IntegrityError:
        conn.rollback()
        result = {'success': False, 'error': f'Ein Kämpfer mit dem Namen "{name}" existiert bereits!'}
    conn.close()
    return jsonify(result)


@app.route('/edit_mitglied', methods=['POST'])
@login_required
def edit_mitglied():
    mitglied_id = request.form.get('mitglied_id')
    aktion = request.form.get('aktion')
    conn = get_db()

    if aktion == 'loeschen':
        conn.execute(
            "DELETE FROM mitglieder WHERE id = ? AND haushalt_id = ?",
            (mitglied_id, current_haushalt_id())
        )
        conn.commit()
        conn.close()
        return jsonify({'success': True})

    if aktion == 'speichern':
        neuer_name = request.form.get('mitglied_name', '').strip()
        if not neuer_name:
            conn.close()
            return jsonify({'success': False, 'error': 'Name darf nicht leer sein.'})
        try:
            conn.execute(
                "UPDATE mitglieder SET name = ? WHERE id = ? AND haushalt_id = ?",
                (neuer_name, mitglied_id, current_haushalt_id())
            )
            conn.commit()
            result = {'success': True}
        except sqlite3.IntegrityError:
            conn.rollback()
            result = {'success': False, 'error': f'Der Name "{neuer_name}" wird bereits verwendet!'}
        conn.close()
        return jsonify(result)

    conn.close()
    return jsonify({'success': False, 'error': 'Unbekannte Aktion.'})


# -----------------------------------------------------------------------------
# AUFGABEN
# -----------------------------------------------------------------------------
@app.route('/neue_aufgabe', methods=['POST'])
@login_required
def neue_aufgabe():
    name = request.form.get('aufgaben_name', '').strip()
    punkte = to_float(request.form.get('aufgaben_punkte'))
    if not name:
        return redirect(url_for('home', haushalt_error='Bitte gib einen Namen für die neue Aufgabe ein.'))
    if not math.isfinite(punkte) or punkte < 0:
        return redirect(url_for('home', haushalt_error='Die Punktzahl der Aufgabe darf nicht negativ sein.'))
    conn = get_db()
    conn.execute(
        "INSERT INTO aufgaben (haushalt_id, name, punkte) VALUES (?, ?, ?)",
        (current_haushalt_id(), name, punkte)
    )
    conn.execute("UPDATE accounts SET tutorial_aufgabe = 1 WHERE id = ? AND tutorial_aktiv = 1",
                 (session['account_id'],))
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/edit_aufgabe', methods=['POST'])
@login_required
def edit_aufgabe():
    aufgabe_id = request.form.get('aufgabe_id')
    aktion = request.form.get('aktion')
    conn = get_db()
    if aktion == 'loeschen':
        cur = conn.execute("DELETE FROM aufgaben WHERE id = ? AND haushalt_id = ?", (aufgabe_id, current_haushalt_id()))
        if cur.rowcount == 0:
            conn.close()
            return redirect(url_for('home', haushalt_error='Diese Aufgabe wurde nicht gefunden oder bereits gelöscht.'))
    elif aktion == 'speichern':
        neuer_name = request.form.get('aufgabe_name', '').strip()
        neue_punkte = to_float(request.form.get('aufgabe_punkte'))
        if not neuer_name or not math.isfinite(neue_punkte) or neue_punkte < 0:
            conn.close()
            return redirect(url_for('home', haushalt_error='Bitte gib einen Aufgabennamen und eine nicht negative Punktzahl ein.'))
        conn.execute(
            "UPDATE aufgaben SET name = ?, punkte = ? WHERE id = ? AND haushalt_id = ?",
            (neuer_name, neue_punkte, aufgabe_id, current_haushalt_id())
        )
    else:
        conn.close()
        return redirect(url_for('home', haushalt_error='Die gewünschte Aufgabenaktion ist ungültig.'))
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/aufgaben_speichern', methods=['POST'])
@login_required
def aufgaben_speichern():
    ids = request.form.getlist('aufgabe_id')
    namen = request.form.getlist('aufgabe_name')
    punkte_werte = request.form.getlist('aufgabe_punkte')
    if not (len(ids) == len(namen) == len(punkte_werte)):
        return redirect(url_for('home', haushalt_error='Die Aufgaben konnten nicht vollständig gespeichert werden.'))

    aktualisierungen = []
    try:
        for aufgabe_id, name, punkte_text in zip(ids, namen, punkte_werte):
            nummer = int(aufgabe_id)
            bereinigter_name = name.strip()
            punkte = to_float(punkte_text)
            if not bereinigter_name or not math.isfinite(punkte) or punkte < 0:
                raise ValueError
            aktualisierungen.append((bereinigter_name, punkte, nummer))
    except (TypeError, ValueError):
        return redirect(url_for('home', haushalt_error='Bitte prüfe Namen und Punktzahlen. Punkte dürfen nicht negativ sein.'))

    if len({eintrag[2] for eintrag in aktualisierungen}) != len(aktualisierungen):
        abort(400, description='Eine Aufgabe wurde mehrfach übermittelt.')

    conn = get_db()
    haushalt_id = current_haushalt_id()
    try:
        for name, punkte, aufgabe_id in aktualisierungen:
            cur = conn.execute(
                "UPDATE aufgaben SET name = ?, punkte = ? WHERE id = ? AND haushalt_id = ?",
                (name, punkte, aufgabe_id, haushalt_id)
            )
            if cur.rowcount != 1:
                raise ValueError
        conn.commit()
    except (sqlite3.Error, ValueError):
        conn.rollback()
        conn.close()
        return redirect(url_for('home', haushalt_error='Mindestens eine Aufgabe wurde nicht gefunden. Es wurde nichts gespeichert.'))
    conn.close()
    return redirect(url_for('home'))


@app.route('/aufgabe_archivieren', methods=['POST'])
@login_required
def aufgabe_archivieren():
    aufgabe_id = request.form.get('aufgabe_id')
    mitglied_id = request.form.get('mitglied_id')
    wunsch_zeitpunkt = request.form.get('wunsch_zeitpunkt')
    hh = current_haushalt_id()
    conn = get_db()
    mitglied = conn.execute(
        "SELECT name FROM mitglieder WHERE id = ? AND haushalt_id = ?", (mitglied_id, hh)
    ).fetchone()
    aufgabe = conn.execute(
        "SELECT name, punkte FROM aufgaben WHERE id = ? AND haushalt_id = ? AND aktiv = 1",
        (aufgabe_id, hh)
    ).fetchone()
    if not mitglied or not aufgabe:
        conn.close()
        return jsonify({'success': False, 'error': 'Kämpfer oder Aufgabe wurde nicht gefunden.'})

    try:
        dt = datetime.strptime(wunsch_zeitpunkt, '%Y-%m-%dT%H:%M')
    except (ValueError, TypeError):
        dt = datetime.now()

    conn.execute(
        "UPDATE mitglieder SET punkte = punkte + ? WHERE id = ? AND haushalt_id = ?",
        (aufgabe['punkte'], mitglied_id, hh)
    )
    conn.execute("""
        INSERT INTO historie (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        hh, mitglied['name'], f"Aufgabe erledigt: {aufgabe['name']}", aufgabe['punkte'],
        dt.strftime('%d.%m.%Y %H:%M'), dt.strftime('%Y-%m-%d'),
        f"erledigt_archiviert:{aufgabe_id}"
    ))
    conn.execute(
        "UPDATE aufgaben SET aktiv = 0 WHERE id = ? AND haushalt_id = ? AND aktiv = 1",
        (aufgabe_id, hh)
    )
    tutorial_abschliessen(conn, mitglied_id, dt)
    conn.commit()
    conn.close()
    return jsonify({'success': True})


@app.route('/erledige_aufgabe', methods=['POST'])
@login_required
def erledige_aufgabe():
    print("--- erledige aufgabe!!! ---")
    print(dict(request.form))

    mitglied_id = request.form.get('mitglied_id')
    aufgabe_id = request.form.get('aufgabe_id')
    wunsch_zeitpunkt = request.form.get('wunsch_zeitpunkt')
    hh = current_haushalt_id()

    conn = get_db()
    mitglied = conn.execute(
        "SELECT name, punkte FROM mitglieder WHERE id = ? AND haushalt_id = ?", (mitglied_id, hh)
    ).fetchone()
    aufgabe = conn.execute(
        "SELECT name, punkte FROM aufgaben WHERE id = ? AND haushalt_id = ? AND aktiv = 1", (aufgabe_id, hh)
    ).fetchone()

    if not mitglied or not aufgabe:
        conn.close()
        return jsonify({'success': False, 'error': 'Kämpfer oder Aufgabe nicht gefunden.'})

    try:
        dt = datetime.strptime(wunsch_zeitpunkt, '%Y-%m-%dT%H:%M')
    except (ValueError, TypeError):
        dt = datetime.now()

    heute_zeit = dt.strftime('%d.%m.%Y %H:%M')
    heute_tag = dt.strftime('%Y-%m-%d')

    conn.execute(
        "UPDATE mitglieder SET punkte = punkte + ? WHERE id = ? AND haushalt_id = ?",
        (aufgabe['punkte'], mitglied_id, hh)
    )
    conn.execute("""
        INSERT INTO historie (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
        VALUES (?, ?, ?, ?, ?, ?, 'erledigt')
    """, (hh, mitglied['name'], f"Aufgabe erledigt: {aufgabe['name']}", aufgabe['punkte'], heute_zeit, heute_tag))
    tutorial_abschliessen(conn, mitglied_id, dt)

    conn.commit()
    conn.close()
    return jsonify({'success': True})


@app.route('/edit_historie', methods=['POST'])
@login_required
def edit_historie():
    historie_id = request.form.get('historie_id')
    bearbeitung = request.form.get('bearbeitung')
    hh = current_haushalt_id()
    conn = get_db()

    eintrag = conn.execute("""
        SELECT id, mitglied_name, aktion, punkte_effekt, status
        FROM historie WHERE id = ? AND haushalt_id = ?
    """, (historie_id, hh)).fetchone()
    if not eintrag:
        conn.close()
        return jsonify({'success': False, 'error': 'Der Historieneintrag wurde nicht gefunden.'})

    altes_mitglied = conn.execute(
        "SELECT id FROM mitglieder WHERE name = ? AND haushalt_id = ?",
        (eintrag['mitglied_name'], hh)
    ).fetchone()

    try:
        if bearbeitung == 'loeschen':
            if altes_mitglied:
                conn.execute(
                    "UPDATE mitglieder SET punkte = punkte - ? WHERE id = ? AND haushalt_id = ?",
                    (eintrag['punkte_effekt'], altes_mitglied['id'], hh)
                )
            if (eintrag['status'] or '').startswith('erledigt_archiviert:'):
                try:
                    archivierte_aufgabe_id = int(eintrag['status'].split(':', 1)[1])
                except (ValueError, IndexError):
                    archivierte_aufgabe_id = None
                if archivierte_aufgabe_id is not None:
                    conn.execute(
                        "UPDATE aufgaben SET aktiv = 1 WHERE id = ? AND haushalt_id = ?",
                        (archivierte_aufgabe_id, hh)
                    )
            conn.execute(
                "DELETE FROM historie WHERE id = ? AND haushalt_id = ?",
                (historie_id, hh)
            )
        elif bearbeitung == 'speichern':
            neuer_name = request.form.get('mitglied_name', '').strip()
            neue_aktion = request.form.get('historie_aktion', '').strip()
            neuer_zeitpunkt = request.form.get('historie_zeitpunkt', '')
            punkte_text = request.form.get('punkte_effekt', '').strip()

            if not neuer_name or not neue_aktion or not neuer_zeitpunkt or not punkte_text:
                conn.close()
                return jsonify({'success': False, 'error': 'Bitte alle Felder ausfüllen.'})

            neues_mitglied = conn.execute(
                "SELECT id FROM mitglieder WHERE name = ? AND haushalt_id = ?",
                (neuer_name, hh)
            ).fetchone()
            if not neues_mitglied:
                conn.close()
                return jsonify({'success': False, 'error': 'Der ausgewählte Kämpfer wurde nicht gefunden.'})

            try:
                neue_punkte = float(punkte_text.replace(',', '.'))
                dt = datetime.strptime(neuer_zeitpunkt, '%Y-%m-%dT%H:%M')
            except ValueError:
                conn.close()
                return jsonify({'success': False, 'error': 'Datum, Uhrzeit oder Punktzahl ist ungültig.'})
            if not math.isfinite(neue_punkte):
                conn.close()
                return jsonify({'success': False, 'error': 'Bitte eine normale Punktzahl eingeben.'})

            if altes_mitglied:
                conn.execute(
                    "UPDATE mitglieder SET punkte = punkte - ? WHERE id = ? AND haushalt_id = ?",
                    (eintrag['punkte_effekt'], altes_mitglied['id'], hh)
                )
            conn.execute(
                "UPDATE mitglieder SET punkte = punkte + ? WHERE id = ? AND haushalt_id = ?",
                (neue_punkte, neues_mitglied['id'], hh)
            )
            conn.execute("""
                UPDATE historie
                SET mitglied_name = ?, aktion = ?, punkte_effekt = ?, datum = ?, nur_datum = ?
                WHERE id = ? AND haushalt_id = ?
            """, (
                neuer_name, neue_aktion, neue_punkte,
                dt.strftime('%d.%m.%Y %H:%M'), dt.strftime('%Y-%m-%d'), historie_id, hh
            ))
        else:
            conn.close()
            return jsonify({'success': False, 'error': 'Unbekannte Aktion.'})

        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        conn.close()
        return jsonify({'success': False, 'error': 'Die Änderung konnte nicht gespeichert werden.'})

    conn.close()
    return jsonify({'success': True})


# -----------------------------------------------------------------------------
# WUENSCHE FUER GUTSCHEIN
# -----------------------------------------------------------------------------
@app.route('/neuer_gutschein', methods=['POST'])
@login_required
def neuer_gutschein():
    name = request.form.get('g_name', '').strip()
    kosten = to_float(request.form.get('g_kosten'))
    ersteller = request.form.get('g_ersteller')
    ziel = request.form.get('g_ziel')

    if not name or not ersteller or not ziel:
        return redirect(url_for('home', haushalt_error='Bitte fülle alle Felder für den Gutschein aus.'))
    if not math.isfinite(kosten) or kosten <= 0:
        return redirect(url_for('home', haushalt_error='Bitte gib für den Gutschein Kosten größer als 0 ein.'))

    conn = get_db()
    conn.execute(
        "INSERT INTO gutscheine (haushalt_id, name, kosten, erstellt_von, ziel_person) VALUES (?, ?, ?, ?, ?)",
        (current_haushalt_id(), name, kosten, ersteller, ziel)
    )
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/edit_gutschein', methods=['POST'])
@login_required
def edit_gutschein():
    gutschein_id = request.form.get('gutschein_id')
    aktion = request.form.get('aktion')
    hh = current_haushalt_id()

    conn = get_db()
    if aktion == 'loeschen':
        conn.execute("DELETE FROM gutscheine WHERE id = ? AND haushalt_id = ?", (gutschein_id, hh))
    elif aktion == 'speichern':
        conn.execute("""
            UPDATE gutscheine SET name = ?, kosten = ?, erstellt_von = ?, ziel_person = ?
            WHERE id = ? AND haushalt_id = ?
        """, (
            request.form.get('g_name'), to_float(request.form.get('g_kosten')),
            request.form.get('g_ersteller'), request.form.get('g_ziel'), gutschein_id, hh
        ))
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/gutschein_einloesen', methods=['POST'])
@login_required
def gutschein_einloesen():
    gutschein_id = request.form.get('gutschein_id')
    hh = current_haushalt_id()

    conn = get_db()
    g = conn.execute(
        "SELECT name, kosten, ziel_person, erstellt_von FROM gutscheine WHERE id = ? AND haushalt_id = ?",
        (gutschein_id, hh)
    ).fetchone()

    if not g:
        conn.close()
        return jsonify({'success': False, 'error': 'Dieser Wunsch wurde nicht gefunden.'})

    m = conn.execute(
        "SELECT id, punkte FROM mitglieder WHERE name = ? AND haushalt_id = ?", (g['ziel_person'], hh)
    ).fetchone()

    if not m:
        conn.close()
        return jsonify({'success': False, 'error': f'Kämpfer "{g["ziel_person"]}" wurde nicht gefunden.'})

    if m['punkte'] < g['kosten']:
        conn.close()
        return jsonify({'success': False, 'error': 'Nicht genügend Punkte vorhanden!'})

    jetzt = datetime.now()
    conn.execute("UPDATE mitglieder SET punkte = punkte - ? WHERE id = ? AND haushalt_id = ?",
                 (g['kosten'], m['id'], hh))
    conn.execute("""
        INSERT INTO historie (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
        VALUES (?, ?, ?, ?, ?, ?, 'eingeloest')
    """, (
        hh, g['ziel_person'], f"Gutschein eingelöst: {g['name']} (Eigentümer: {g['erstellt_von']})",
        -g['kosten'], jetzt.strftime('%d.%m.%Y %H:%M'), jetzt.strftime('%Y-%m-%d')
    ))
    conn.execute("DELETE FROM gutscheine WHERE id = ? AND haushalt_id = ?", (gutschein_id, hh))

    conn.commit()
    conn.close()
    return jsonify({'success': True})


@app.route('/abhaken_gutschein', methods=['POST'])
@login_required
def abhaken_gutschein():
    historie_id = request.form.get('historie_id')
    conn = get_db()
    conn.execute(
        "UPDATE historie SET status = 'erledigt' WHERE id = ? AND haushalt_id = ?",
        (historie_id, current_haushalt_id())
    )
    conn.commit()
    conn.close()
    return jsonify({'success': True})


# -----------------------------------------------------------------------------
# ACCOUNT: PASSWORT & RESET
# -----------------------------------------------------------------------------
@app.route('/change_password', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def change_password():
    altes_pw = request.form.get('altes_passwort', '')
    neues_pw = request.form.get('neues_passwort', '')

    conn = get_db()
    account = conn.execute(
        "SELECT password_hash FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()

    if not account or not check_password_hash(account['password_hash'], altes_pw):
        conn.close()
        return jsonify({'success': False, 'error': 'Das aktuelle Passwort ist falsch.'})

    regel_fehler = passwort_fehler(neues_pw)
    if regel_fehler:
        conn.close()
        return jsonify({'success': False, 'error': regel_fehler})

    neuer_hash = generate_password_hash(neues_pw)
    conn.execute(
        "UPDATE accounts SET password_hash = ? WHERE id = ?",
        (neuer_hash, session['account_id'])
    )
    conn.commit()
    conn.close()
    session['password_token'] = session_passwort_token(neuer_hash)
    session.permanent = True
    return jsonify({'success': True})


@app.route('/newsletter_einstellung', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def newsletter_einstellung():
    zugestimmt = request.form.get('newsletter_wert') == '1'
    zeitpunkt = berlin_jetzt().strftime('%Y-%m-%d %H:%M:%S')
    conn = get_db()
    account = conn.execute(
        "SELECT id FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()
    if not account:
        conn.close()
        abort(404)
    conn.execute("""
        UPDATE accounts
        SET newsletter_zustimmung = ?, newsletter_geaendert_am = ?
        WHERE id = ?
    """, (1 if zugestimmt else 0, zeitpunkt, session['account_id']))
    audit_schreiben(
        conn,
        'E-Mail-Neuigkeiten zugestimmt' if zugestimmt else 'E-Mail-Neuigkeiten abgelehnt oder widerrufen',
        'newsletter_einstellung', session['account_id']
    )
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/reset_app', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def reset_app():
    passwort = request.form.get('reset_password', '')
    hh = current_haushalt_id()

    conn = get_db()
    account = conn.execute(
        "SELECT password_hash FROM accounts WHERE id = ?", (session['account_id'],)
    ).fetchone()

    if not account or not check_password_hash(account['password_hash'], passwort):
        conn.close()
        return jsonify({'success': False, 'error': 'Falsches Passwort!'})

    conn.execute("DELETE FROM mitglieder WHERE haushalt_id = ?", (hh,))
    conn.execute("DELETE FROM aufgaben WHERE haushalt_id = ?", (hh,))
    conn.execute("DELETE FROM gutscheine WHERE haushalt_id = ?", (hh,))
    conn.execute("DELETE FROM historie WHERE haushalt_id = ?", (hh,))
    conn.commit()
    conn.close()
    return jsonify({'success': True})


# -----------------------------------------------------------------------------
# BACKUP: gesamter Haushalt (alle verknuepften E-Mails teilen sich dieselben Daten)
# -----------------------------------------------------------------------------
@app.route('/download_backup')
@login_required
@demo_nicht_erlaubt
def download_backup():
    hh = current_haushalt_id()
    temp_path = f"backup_export_{hh}.db"
    if os.path.exists(temp_path):
        os.remove(temp_path)

    lite = sqlite3.connect(temp_path)
    lc = lite.cursor()
    lc.execute("CREATE TABLE mitglieder (name TEXT, punkte REAL)")
    lc.execute("CREATE TABLE aufgaben (name TEXT, punkte REAL, aktiv INTEGER NOT NULL DEFAULT 1)")
    lc.execute("CREATE TABLE gutscheine (name TEXT, kosten REAL, erstellt_von TEXT, ziel_person TEXT)")
    lc.execute("CREATE TABLE historie (mitglied_name TEXT, aktion TEXT, punkte_effekt REAL, datum TEXT, nur_datum TEXT, status TEXT)")

    conn = get_db()
    for r in conn.execute("SELECT name, punkte FROM mitglieder WHERE haushalt_id = ?", (hh,)).fetchall():
        lc.execute("INSERT INTO mitglieder VALUES (?, ?)", (r['name'], r['punkte']))
    for r in conn.execute("SELECT name, punkte, aktiv FROM aufgaben WHERE haushalt_id = ?", (hh,)).fetchall():
        lc.execute("INSERT INTO aufgaben VALUES (?, ?, ?)", (r['name'], r['punkte'], r['aktiv']))
    for r in conn.execute(
            "SELECT name, kosten, erstellt_von, ziel_person FROM gutscheine WHERE haushalt_id = ?", (hh,)).fetchall():
        lc.execute("INSERT INTO gutscheine VALUES (?, ?, ?, ?)",
                   (r['name'], r['kosten'], r['erstellt_von'], r['ziel_person']))
    for r in conn.execute("""
            SELECT mitglied_name, aktion, punkte_effekt, datum, nur_datum, status
            FROM historie WHERE haushalt_id = ?
        """, (hh,)).fetchall():
        lc.execute("INSERT INTO historie VALUES (?, ?, ?, ?, ?, ?)",
                   (r['mitglied_name'], r['aktion'], r['punkte_effekt'], r['datum'], r['nur_datum'], r['status']))

    lite.commit()
    lite.close()
    conn.close()

    return send_file(
        temp_path, as_attachment=True,
        download_name=f"todobattle_backup_{datetime.now().strftime('%Y%m%d_%H%M')}.db"
    )


@app.route('/upload_backup', methods=['POST'])
@login_required
@demo_nicht_erlaubt
def upload_backup():
    file = request.files.get('backup_file')
    if not file or not file.filename.lower().endswith('.db'):
        return jsonify({'success': False, 'error': 'Bitte eine .db-Datei hochladen.'})

    hh = current_haushalt_id()
    temp_datei = tempfile.NamedTemporaryFile(
        prefix='todobattle_import_', suffix='.db', dir=BASE_DIR, delete=False
    )
    temp_path = temp_datei.name
    temp_datei.close()
    file.save(temp_path)

    lite = None
    conn = None

    try:
        with open(temp_path, 'rb') as backup_datei:
            if backup_datei.read(16) != b'SQLite format 3\x00':
                raise ValueError('Kein gültiger SQLite-Dateikopf')

        backup_uri = Path(temp_path).resolve().as_uri() + '?mode=ro'
        lite = sqlite3.connect(backup_uri, uri=True)
        lite.row_factory = sqlite3.Row
        lc = lite.cursor()

        pruefergebnis = lc.execute('PRAGMA quick_check').fetchone()
        if not pruefergebnis or pruefergebnis[0] != 'ok':
            raise ValueError('SQLite-Integritätsprüfung fehlgeschlagen')

        def table_exists(name):
            return bool(lc.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)
            ).fetchone())

        def cols_of(name):
            return [row[1] for row in lc.execute(f"PRAGMA table_info({name})").fetchall()]

        pflichtspalten = {
            'mitglieder': {'name', 'punkte'},
            'aufgaben': {'name', 'punkte'},
            'gutscheine': {'name', 'kosten', 'erstellt_von', 'ziel_person'},
            'historie': {'aktion', 'punkte_effekt', 'datum', 'nur_datum', 'status'},
        }
        for tabelle, erwartet in pflichtspalten.items():
            if not table_exists(tabelle):
                raise ValueError(f'Pflichttabelle fehlt: {tabelle}')
            vorhanden = set(cols_of(tabelle))
            if not erwartet.issubset(vorhanden):
                raise ValueError(f'Pflichtspalten fehlen: {tabelle}')
            if tabelle == 'historie' and not {'mitglied_name', 'wer'}.intersection(vorhanden):
                raise ValueError('Personenspalte in historie fehlt')
            anzahl = lc.execute(f"SELECT COUNT(*) FROM {tabelle}").fetchone()[0]
            if anzahl > MAX_BACKUP_ROWS:
                raise ValueError(f'Zu viele Datensätze: {tabelle}')

        conn = get_db()
        conn.execute("DELETE FROM mitglieder WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM aufgaben WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM gutscheine WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM historie WHERE haushalt_id = ?", (hh,))

        for r in lc.execute("SELECT name, punkte FROM mitglieder").fetchall():
            conn.execute(
                "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, ?) "
                "ON CONFLICT(haushalt_id, name) DO NOTHING",
                (hh, r['name'], r['punkte'])
            )

        aufgaben_spalten = set(cols_of('aufgaben'))
        aufgaben_abfrage = "SELECT name, punkte, aktiv FROM aufgaben" if 'aktiv' in aufgaben_spalten else "SELECT name, punkte, 1 AS aktiv FROM aufgaben"
        for r in lc.execute(aufgaben_abfrage).fetchall():
            conn.execute("INSERT INTO aufgaben (haushalt_id, name, punkte, aktiv) VALUES (?, ?, ?, ?)",
                         (hh, r['name'], r['punkte'], 1 if r['aktiv'] else 0))

        for r in lc.execute("SELECT name, kosten, erstellt_von, ziel_person FROM gutscheine").fetchall():
            conn.execute(
                "INSERT INTO gutscheine (haushalt_id, name, kosten, erstellt_von, ziel_person) VALUES (?, ?, ?, ?, ?)",
                (hh, r['name'], r['kosten'], r['erstellt_von'], r['ziel_person'])
            )

        spalten = cols_of('historie')
        wer_col = 'mitglied_name' if 'mitglied_name' in spalten else 'wer'
        for r in lc.execute(
                f"SELECT {wer_col} as mitglied_name, aktion, punkte_effekt, datum, nur_datum, status FROM historie").fetchall():
            conn.execute("""
                INSERT INTO historie (haushalt_id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (hh, r['mitglied_name'], r['aktion'], r['punkte_effekt'], r['datum'], r['nur_datum'], r['status']))

        conn.commit()
        ergebnis = {'success': True}

    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        app.logger.warning('Backup-Import abgelehnt: %s', e)
        ergebnis = {
            'success': False,
            'error': 'Import fehlgeschlagen. Die Backup-Datei ist beschädigt, unvollständig oder nicht kompatibel.'
        }

    finally:
        # Verbindungen MUESSEN geschlossen sein, bevor wir die Datei loeschen -
        # unter Windows bleibt die Datei sonst gesperrt (PermissionError).
        if conn is not None:
            conn.close()
        if lite is not None:
            lite.close()
        if os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass  # Datei konnte nicht geloescht werden - kein kritischer Fehler

    return jsonify(ergebnis)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
