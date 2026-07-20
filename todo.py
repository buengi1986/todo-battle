import os
import sqlite3
import secrets
import string
from datetime import datetime
from functools import wraps

from flask import Flask, render_template, request, jsonify, redirect, url_for, send_file, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'bitte-in-produktion-aendern-12345')
app.config['JSON_AS_ASCII'] = False

DB_FILE = "todobattle.db"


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


app.jinja_env.filters['pkt'] = fmt_pkt


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if not session.get('account_id'):
            return redirect(url_for('login'))
        return view_func(*args, **kwargs)
    return wrapper


def current_haushalt_id():
    return session['haushalt_id']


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
def get_mitglieder():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, punkte FROM mitglieder WHERE haushalt_id = ? ORDER BY punkte DESC, name ASC",
        (current_haushalt_id(),)
    ).fetchall()
    conn.close()
    return rows


def get_aufgaben():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, punkte FROM aufgaben WHERE haushalt_id = ? ORDER BY name ASC",
        (current_haushalt_id(),)
    ).fetchall()
    conn.close()
    return rows


def get_gutscheine():
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, kosten, erstellt_von, ziel_person FROM gutscheine WHERE haushalt_id = ? ORDER BY name ASC",
        (current_haushalt_id(),)
    ).fetchall()
    conn.close()
    return rows


def get_historie():
    conn = get_db()
    rows = conn.execute("""
        SELECT id, mitglied_name, aktion, punkte_effekt, datum, nur_datum, status
        FROM historie WHERE haushalt_id = ? ORDER BY id DESC
    """, (current_haushalt_id(),)).fetchall()
    conn.close()
    return rows


def get_chart_daten():
    conn = get_db()
    rows = conn.execute("""
        SELECT mitglied_name, SUM(punkte_effekt) as summe
        FROM historie
        WHERE haushalt_id = ? AND punkte_effekt > 0
        GROUP BY mitglied_name
        ORDER BY summe DESC
    """, (current_haushalt_id(),)).fetchall()
    conn.close()
    return [{'name': r['mitglied_name'], 'summe': r['summe']} for r in rows]


def get_einladungscode():
    conn = get_db()
    row = conn.execute(
        "SELECT einladungscode FROM haushalte WHERE id = ?", (current_haushalt_id(),)
    ).fetchone()
    conn.close()
    return row['einladungscode'] if row else ''


def get_haushalt_mitglieder_accounts():
    """Alle E-Mail-Adressen, die zum aktuellen Haushalt gehoeren (fuer die Einrichtungsseite)."""
    conn = get_db()
    rows = conn.execute(
        "SELECT email FROM accounts WHERE haushalt_id = ? ORDER BY email ASC",
        (current_haushalt_id(),)
    ).fetchall()
    conn.close()
    return [r['email'] for r in rows]


# -----------------------------------------------------------------------------
# LOGIN / REGISTRIERUNG
# -----------------------------------------------------------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html', error=None)

    email = request.form.get('email', '').strip().lower()
    passwort = request.form.get('passwort', '')
    passwort_wiederholen = request.form.get('passwort_wiederholen', '')
    modus = request.form.get('modus', 'neu')
    einladungscode = request.form.get('einladungscode', '').strip().upper()

    if not email or '@' not in email:
        return render_template('register.html', error='Bitte eine gültige E-Mail-Adresse angeben.')
    if len(passwort) < 4:
        return render_template('register.html', error='Das Passwort muss mindestens 4 Zeichen haben.')
    if passwort != passwort_wiederholen:
        return render_template('register.html', error='Die Passwörter stimmen nicht überein.')

    conn = get_db()
    cur = conn.cursor()

    if modus == 'beitreten':
        if not einladungscode:
            conn.close()
            return render_template('register.html', error='Bitte einen Einladungscode eingeben.')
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

    try:
        cur.execute(
            "INSERT INTO accounts (email, password_hash, haushalt_id, erstellt_am) VALUES (?, ?, ?, ?)",
            (email, generate_password_hash(passwort), haushalt_id, datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return render_template('register.html', error=f'Die E-Mail-Adresse "{email}" ist bereits registriert.')

    account_id = cur.lastrowid
    conn.close()

    session['account_id'] = account_id
    session['account_email'] = email
    session['haushalt_id'] = haushalt_id
    return redirect(url_for('einrichtung'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html', error=None)

    email = request.form.get('email', '').strip().lower()
    passwort = request.form.get('passwort', '')

    conn = get_db()
    account = conn.execute(
        "SELECT id, password_hash, haushalt_id FROM accounts WHERE email = ?", (email,)
    ).fetchone()
    conn.close()

    if not account or not check_password_hash(account['password_hash'], passwort):
        return render_template('login.html', error='E-Mail oder Passwort ist falsch.')

    session['account_id'] = account['id']
    session['account_email'] = email
    session['haushalt_id'] = account['haushalt_id']
    return redirect(url_for('home'))


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# -----------------------------------------------------------------------------
# SEITEN
# -----------------------------------------------------------------------------
@app.route('/')
@login_required
def home():
    mitglieder = get_mitglieder()
    if not mitglieder:
        return redirect(url_for('einrichtung'))

    return render_template(
        'index.html',
        mitglieder=mitglieder,
        aufgaben=get_aufgaben(),
        gutscheine=get_gutscheine(),
        historie=get_historie(),
        chart_daten=get_chart_daten(),
        account_email=session.get('account_email', ''),
        einladungscode=get_einladungscode()
    )


@app.route('/einrichtung')
@login_required
def einrichtung():
    return render_template(
        'einrichtung.html',
        mitglieder=get_mitglieder(),
        account_email=session.get('account_email', ''),
        einladungscode=get_einladungscode(),
        haushalt_accounts=get_haushalt_mitglieder_accounts()
    )


@app.route('/setup_app', methods=['POST'])
@login_required
def setup_app():
    name = request.form.get('mitglied_name', '').strip()
    if name:
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, 0)",
                (current_haushalt_id(), name)
            )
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
        conn.execute(
            "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, 0)",
            (current_haushalt_id(), name)
        )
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
    conn = get_db()
    conn.execute(
        "INSERT INTO aufgaben (haushalt_id, name, punkte) VALUES (?, ?, ?)",
        (current_haushalt_id(), name, punkte)
    )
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
        conn.execute("DELETE FROM aufgaben WHERE id = ? AND haushalt_id = ?", (aufgabe_id, current_haushalt_id()))
    elif aktion == 'speichern':
        conn.execute(
            "UPDATE aufgaben SET name = ?, punkte = ? WHERE id = ? AND haushalt_id = ?",
            (request.form.get('aufgabe_name'), to_float(request.form.get('aufgabe_punkte')),
             aufgabe_id, current_haushalt_id())
        )
    conn.commit()
    conn.close()
    return redirect(url_for('home'))


@app.route('/erledige_aufgabe', methods=['POST'])
@login_required
def erledige_aufgabe():
    mitglied_id = request.form.get('mitglied_id')
    aufgabe_id = request.form.get('aufgabe_id')
    wunsch_zeitpunkt = request.form.get('wunsch_zeitpunkt')
    hh = current_haushalt_id()

    conn = get_db()
    mitglied = conn.execute(
        "SELECT name, punkte FROM mitglieder WHERE id = ? AND haushalt_id = ?", (mitglied_id, hh)
    ).fetchone()
    aufgabe = conn.execute(
        "SELECT name, punkte FROM aufgaben WHERE id = ? AND haushalt_id = ?", (aufgabe_id, hh)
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

    conn.commit()
    conn.close()
    return jsonify({'success': True})


# -----------------------------------------------------------------------------
# WUENSCHE FUER GUTSCHEIN
# -----------------------------------------------------------------------------
@app.route('/neuer_gutschein', methods=['POST'])
@login_required
def neuer_gutschein():
    name = request.form.get('g_name')
    kosten = to_float(request.form.get('g_kosten'))
    ersteller = request.form.get('g_ersteller')
    ziel = request.form.get('g_ziel')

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

    if len(neues_pw) < 4:
        conn.close()
        return jsonify({'success': False, 'error': 'Das neue Passwort muss mindestens 4 Zeichen haben.'})

    conn.execute(
        "UPDATE accounts SET password_hash = ? WHERE id = ?",
        (generate_password_hash(neues_pw), session['account_id'])
    )
    conn.commit()
    conn.close()
    return jsonify({'success': True})


@app.route('/reset_app', methods=['POST'])
@login_required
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
def download_backup():
    hh = current_haushalt_id()
    temp_path = f"backup_export_{hh}.db"
    if os.path.exists(temp_path):
        os.remove(temp_path)

    lite = sqlite3.connect(temp_path)
    lc = lite.cursor()
    lc.execute("CREATE TABLE mitglieder (name TEXT, punkte REAL)")
    lc.execute("CREATE TABLE aufgaben (name TEXT, punkte REAL)")
    lc.execute("CREATE TABLE gutscheine (name TEXT, kosten REAL, erstellt_von TEXT, ziel_person TEXT)")
    lc.execute("CREATE TABLE historie (mitglied_name TEXT, aktion TEXT, punkte_effekt REAL, datum TEXT, nur_datum TEXT, status TEXT)")

    conn = get_db()
    for r in conn.execute("SELECT name, punkte FROM mitglieder WHERE haushalt_id = ?", (hh,)).fetchall():
        lc.execute("INSERT INTO mitglieder VALUES (?, ?)", (r['name'], r['punkte']))
    for r in conn.execute("SELECT name, punkte FROM aufgaben WHERE haushalt_id = ?", (hh,)).fetchall():
        lc.execute("INSERT INTO aufgaben VALUES (?, ?)", (r['name'], r['punkte']))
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
def upload_backup():
    file = request.files.get('backup_file')
    if not file or not file.filename.endswith('.db'):
        return jsonify({'success': False, 'error': 'Bitte eine .db-Datei hochladen.'})

    hh = current_haushalt_id()
    temp_path = f"backup_import_{hh}.db"
    file.save(temp_path)

    lite = None
    conn = None

    try:
        lite = sqlite3.connect(temp_path)
        lite.row_factory = sqlite3.Row
        lc = lite.cursor()

        def table_exists(name):
            return bool(lc.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)
            ).fetchone())

        def cols_of(name):
            return [row[1] for row in lc.execute(f"PRAGMA table_info({name})").fetchall()]

        conn = get_db()
        conn.execute("DELETE FROM mitglieder WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM aufgaben WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM gutscheine WHERE haushalt_id = ?", (hh,))
        conn.execute("DELETE FROM historie WHERE haushalt_id = ?", (hh,))

        if table_exists('mitglieder'):
            for r in lc.execute("SELECT name, punkte FROM mitglieder").fetchall():
                conn.execute(
                    "INSERT INTO mitglieder (haushalt_id, name, punkte) VALUES (?, ?, ?) "
                    "ON CONFLICT(haushalt_id, name) DO NOTHING",
                    (hh, r['name'], r['punkte'])
                )

        if table_exists('aufgaben'):
            for r in lc.execute("SELECT name, punkte FROM aufgaben").fetchall():
                conn.execute("INSERT INTO aufgaben (haushalt_id, name, punkte) VALUES (?, ?, ?)",
                             (hh, r['name'], r['punkte']))

        if table_exists('gutscheine'):
            for r in lc.execute("SELECT name, kosten, erstellt_von, ziel_person FROM gutscheine").fetchall():
                conn.execute(
                    "INSERT INTO gutscheine (haushalt_id, name, kosten, erstellt_von, ziel_person) VALUES (?, ?, ?, ?, ?)",
                    (hh, r['name'], r['kosten'], r['erstellt_von'], r['ziel_person'])
                )

        if table_exists('historie'):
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
        ergebnis = {'success': False, 'error': f'Import fehlgeschlagen: {str(e)}'}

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
    app.run(host='0.0.0.0', port=5000, debug=True)
