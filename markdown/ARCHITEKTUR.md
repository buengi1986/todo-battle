# TodoBattle – Architektur

## Projektbeschreibung

TodoBattle ist eine webbasierte Haushalts- und Aufgabenverwaltung mit Gamification.

Benutzer können:

- einen Haushalt erstellen
- weitere Benutzer per Einladungscode einladen
- Aufgaben anlegen
- Aufgaben erledigen
- Punkte sammeln
- Gutscheine freischalten
- Punkte wieder einlösen
- den Verlauf aller Aktionen verfolgen
- Backups erstellen und wieder importieren

Die Anwendung basiert vollständig auf Flask und SQLite.

---

# Technologien

Backend

- Python
- Flask
- SQLite3

Frontend

- HTML
- CSS
- JavaScript

Sicherheit

- Passwort-Hashing (Werkzeug)
- Flask Session
- Login-System

---

# Datenbank

## Tabellen

### accounts

Speichert Benutzerkonten.

Spalten

- id
- email
- password_hash
- haushalt_id
- erstellt_am

---

### haushalte

Ein Haushalt besitzt mehrere Benutzer.

Spalten

- id
- einladungscode
- erstellt_am

---

### mitglieder

Speichert die Kämpfer eines Haushalts.

Spalten

- id
- haushalt_id
- name
- punkte

---

### aufgaben

Speichert Aufgaben.

Spalten

- id
- haushalt_id
- name
- punkte

---

### gutscheine

Belohnungen.

Spalten

- id
- haushalt_id
- name
- kosten
- erstellt_von
- ziel_person

---

### historie

Speichert alle erledigten Aktionen.

Spalten

- id
- haushalt_id
- mitglied_name
- aktion
- punkte_effekt
- datum
- nur_datum
- status

---

# Ablauf

Registrierung

↓

Haushalt erstellen oder beitreten

↓

Login

↓

Einrichtung

↓

Mitglieder anlegen

↓

Aufgaben anlegen

↓

Punkte sammeln

↓

Gutscheine einlösen

↓

Historie anzeigen

↓

Backup erstellen

---

# Sicherheitskonzept

- Passwort wird gehasht gespeichert.
- Jeder Haushalt besitzt eigene Daten.
- Zugriff erfolgt ausschließlich über Sessions.
- Alle Datenbankzugriffe sind haushaltsbezogen.

---

# Wichtige Funktionen

Login

Authentifizierung über Flask Session.

Mitglieder

Verwaltung der Kämpfer.

Aufgaben

Vergeben Punkte.

Gutscheine

Verbrauchen Punkte.

Historie

Speichert sämtliche Aktionen.

Backup

Exportiert und importiert den kompletten Haushalt.

---

# Projektziel

Eine leicht bedienbare Familien-App zur Motivation bei Haushaltsaufgaben.
