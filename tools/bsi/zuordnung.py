#!/usr/bin/env python3
"""Erzeugt docs/bsi/kompendium-2023.tsv und docs/bsi/grundschutz-plusplus.tsv.

Liest die Originale unter Dokumentation/BSI (nicht versioniert): den Text des IT-Grundschutz-
Kompendiums Edition 2023 (pdftotext -layout), die Zuordnung IT-GS 2023 -> Grundschutz++ und den
Grundschutz++-Anwenderkatalog. Die Einstufung "Zuständig" und die Umsetzungshinweise sind unsere
eigenen (Dictionary unten); alles ohne Eintrag gilt als Aufgabe des Betreibers.

Aufruf aus dem Projektordner:  python3 -I tools/bsi/zuordnung.py
"""
import collections, json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BSI = ROOT / "Dokumentation" / "BSI"
OUT = ROOT / "docs" / "bsi"
BAUSTEINE = ["APP.5.4", "NET.4.2", "APP.3.1", "APP.3.2", "APP.4.3", "APP.6", "CON.1", "CON.2",
             "CON.3", "CON.8", "CON.10", "OPS.1.1.3", "OPS.1.1.5", "OPS.1.1.6", "ORP.4", "DER.1",
             "DER.4", "SYS.1.1", "SYS.1.2", "SYS.1.3", "SYS.1.5", "NET.1.1"]

# Zuständig: P = Produkt (Hersteller), B = Betreiber, PB = beide (Produkt liefert Funktion/Doku,
# Betreiber setzt um). Bausteinweise Vorgabe, dann Einzelfälle.
DEFAULT = {"CON.8": "P", "CON.10": "P"}
# ID -> (Zuständig, Phase, Umsetzung im Produkt)
EINZELN = {
 "CON.8.A1": ("P", "P6", "Ein verantwortlicher Eigentümer; Entwicklung, Review und Freigabe über Pull-Requests; Sicherheitsverantwortung je Regel SRV-SR"),
 "CON.8.A2": ("P", "P6", "Iterativ in Phasen (P0…P8) mit Pull-Requests, Review vor jedem Merge und CI als Abnahme"),
 "CON.8.A3": ("P", "P6", "Rust und cargo; Pakete mit fester Toolchain (1.100.1, rustup geprüft), Image mit dem Rust der per Digest gepinnten Basis; Build aus Git-Archiven"),
 "CON.8.A5": ("P", "P6", "Sans-I/O-Zustandsmaschinen, Grenzen für alle Eingaben, fail closed (SRV-SR-05/06), Rollen getrennt (SRV-SR-29)"),
 "CON.8.A6": ("P", "P6", "Abhängigkeiten in Cargo.lock gepinnt, cargo deny (Lizenzen, Advisories, Quellen), SBOM je Release (SRV-SR-15)"),
 "CON.8.A7": ("P", "P6", "Unit-, Integrations- und Fuzz-Tests je Regel (docs/security-tests.md), Paket- und MAC-Tests in VMs"),
 "CON.8.A8": ("P", "P6", "Signierte Releases mit Sigstore und Herkunftsnachweis; Fehlerbehebung nur auf main und neuestem Release (SECURITY.md)"),
 "CON.8.A10": ("P", "P6", "Git, signierte Commits, Pull-Requests, Squash-Merge, geschützter main-Zweig"),
 "CON.8.A11": ("P", "P6", "Verbindliche Entwicklungsregeln in CLAUDE.md/AGENTS.md (Belegpflicht, Clean Room, keine Panics, Kryptografie)"),
 "CON.8.A12": ("P", "P6", "Architektur (docs/architecture), Bedrohungsmodell und Regeln (docs/security.md), Betrieb (docs/operations, deploy/README.md)"),
 "CON.8.A14": ("P", "P6", "Herstellerseitig: Regeln und Belege im Repository; Schulung der Betreiber über docs/operations"),
 "CON.8.A16": ("P", "P6", "Phasenplan, Review vor Merge, Qualitätstore (fmt, clippy, Tests, deny, Fuzz) als Abnahme je Änderung"),
 "CON.8.A17": ("P", "P6", "Werkzeuge mit festen Versionen (Paket-Toolchain, cargo-deny), Helm mit Prüfsumme; nur GitHub-gehostete Runner"),
 "CON.8.A18": ("P", "P6", "CodeQL (Standardeinrichtung), cargo deny und Advisories in CI; Audit-Issues vor neuen Funktionen"),
 "CON.8.A19": ("P", "P6", "Releases aus Git-Archiven gebaut, signiert und attestiert; Prüfsummen und Sigstore-Prüfung vor Installation"),
 "CON.8.A20": ("P", "P6", "cargo deny, Advisories, SBOM; Container-Basis per Digest gepinnt und gescannt (SRV-SR-15/48)"),
 "CON.8.A21": ("P", "P6", "Bedrohungsmodell A1…A8 in docs/security.md, je Regel Bedrohung, Technik, Grenzen"),
 "CON.8.A22": ("P", "P6", "Regeln SRV-SR-nn mit Tests; Abgleich je Schritt mit BSI, NIST SP 800-53 High, ENS Alta, IEC 62443"),
 "CON.10.A1": ("P", "P6", "Zentrale Authentisierung: Kerberos (AES), TLS-DSK, OIDC mit DPoP (SRV-SR-02/18/31/43); Begrenzung fehlgeschlagener Versuche (SRV-SR-07)"),
 "CON.10.A2": ("P", "P6", "Jede Anfrage gegen die Identität der Sicherheitsassoziation und Objektrechte geprüft (SRV-SR-03/08/39); Admin nach Rolle (SRV-SR-11)"),
 "CON.10.A3": ("P", "P6", "Sicherheitsassoziationen und Tokens zufällig, befristet, an TLS gebunden (SRV-SR-04/31/47); Abmeldung beendet sie; Widerruf SRV-SR-34"),
 "CON.10.A4": ("P", "P6", "Autodiscover nur URLs der eigenen SIP-Domänen (SRV-SR-17); keine Weiterleitung auf fremde Ziele"),
 "CON.10.A5": ("P", "P6", "Keine Upload-Funktion für Dateien; Anhänge nicht serverseitig gespeichert"),
 "CON.10.A6": ("P", "P6", "Begrenzungen je Verbindung, Konto und Quelle, Lastabwurf, Fristen (SRV-SR-07/41)"),
 "CON.10.A7": ("P", "P6", "Zugangsdaten nur über TLS, keine Kennwörter gespeichert (Kerberos/Zertifikat), Cache-Control no-store/private, Geheimnisse verschlüsselt (SRV-SR-16)"),
 "CON.10.A8": ("P", "P6", "Alle Parser begrenzt, geprüfte Arithmetik, fail closed, Fuzzing (SRV-SR-05); XML ohne externe Entitäten"),
 "CON.10.A9": ("P", "P6", "Nur vorbereitete Anweisungen mit gebundenen Parametern (SQLite, PostgreSQL)"),
 "CON.10.A10": ("P", "P6", "Fehlerantworten ohne interne Details; Admin-API nur über mTLS (SRV-SR-11)"),
 "CON.10.A11": ("P", "P6", "Architektur mit Komponenten, Abhängigkeiten und Kryptografie in docs/architecture und docs/bsi/krypto-abgleich.md"),
 "CON.10.A12": ("P", "P6", "Vier-Augen-Prinzip für Benutzer-, Raum- und OIDC-Änderungen (SRV-SR-44), Bestätigung erst nach Commit (SRV-SR-38)"),
 "CON.10.A13": ("P", "P6", "Fehler beenden nur die betroffene Anfrage, keine Panics (SRV-SR-06), fail closed; Fehler im Audit-Log"),
 "CON.10.A14": ("P", "P6", "Jede HTTPS-Antwort mit HSTS und nosniff; Join-Seite zusätzlich CSP default-src 'none', frame-ancestors 'none', no-store, no-referrer; keine Cookies"),
 "CON.10.A15": ("P", "P6", "Keine Cookie-Sitzungen: Zustandsänderungen nur mit Token/Zertifikat je Anfrage (DPoP, mTLS)"),
 "CON.10.A16": ("P", "P6", "MFA über den Identitätsanbieter (OIDC); Kerberos je nach Verzeichnis (z. B. Smartcard); TLS-DSK ist kein zweiter Faktor"),
 "CON.10.A17": ("P", "P6", "Ressourcenbudgets je Benutzer, Dialog und Quelle (SRV-SR-07/40/41); Audit-Ausfall meldet nicht bereit (SRV-SR-45), SIEM-Warteschlange begrenzt (SRV-SR-64)"),
 "CON.10.A18": ("P", "P6", "TLS 1.3 mit PQ-Hybriden, AES-256-GCM für Ruhedaten und Medien (SRV-SR-01/16/50)"),
 "APP.5.4.A1": ("B", "P6", "Herstellerdoku: Dienste, Datenflüsse, Abhängigkeiten, Netztrennung"),
 "APP.5.4.A2": ("PB", "P6", "Bandbreiten- und Portangaben je Dienst in der Betriebsdoku"),
 "APP.5.4.A3": ("PB", "P6", "Mitgelieferte Selbsttests (synthetische Anmeldung, IM, Präsenz, Konferenz)"),
 "APP.5.4.A4": ("P", "P1", "Jeder Dienst einzeln abschaltbar, Voreinstellung minimal; Gesprächsprotokolle nur minimal"),
 "APP.5.4.A5": ("PB", "P1", "Rollen für Benutzer, Konferenz (Organisator/Referent/Teilnehmer) und Administration"),
 "APP.5.4.A6": ("P", "P1", "TLS auf allen Strecken, SRTP für Medien, Ruhedaten verschlüsselt; Status an Client"),
 "APP.5.4.A7": ("PB", "P4", "Lobby, nur Eingeladene, Moderationsrechte, Aufzeichnungsregeln"),
 "APP.5.4.A8": ("B", "-", "Kein SIP-Trunk im Umfang"),
 "APP.5.4.A9": ("P", "P1", "Sichere Voreinstellungen; Ruhedaten verschlüsselt; nur interne Benutzer; Präsenz einschränkbar; Malware-Prüfschnittstelle für Dateien (offen)"),
 "APP.5.4.A10": ("P", "P1", "Keine Inhaltsauswertung im Server"),
 "APP.5.4.A11": ("P", "P3", "Cluster, Redundanz, Monitoring; Call Admission Control (MS-TURNBWM) in P7"),
 "APP.5.4.A12": ("PB", "P6", "Notfallhandbuch: Wiederanlauf-Reihenfolge"),
 "APP.5.4.A13": ("B", "-", "Kein SIP-Trunk im Umfang"),
 "APP.5.4.A14": ("P", "offen", "Zielkonflikt: SfB-Profil kennt keine Ende-zu-Ende-Verschlüsselung (siehe zielkonflikte.md)"),
 "APP.5.4.A15": ("P", "P1", "Keine KI-Funktionen im Server"),
 "APP.5.4.A16": ("B", "-", "Netzübergänge des Betreibers"),
 "APP.5.4.A17": ("PB", "P1", "Dienste einschränkbar, MFA über Kerberos/PKINIT bzw. Zertifikat (TLS-DSK), Metadaten minimal, Admin sieht keine Inhalte"),
 "APP.5.4.A18": ("P", "P1", "Sicherheitsereignisse strukturiert für SIEM, MCUs eingeschlossen"),
 "NET.4.2.A5": ("PB", "P1", "Sichere Voreinstellungen der Middleware (Server)"),
 "NET.4.2.A8": ("P", "P1", "SIP über TLS, SRTP"),
 "NET.4.2.A9": ("PB", "P6", "Herstellerdoku für die Auswahl"),
 "NET.4.2.A13": ("PB", "P6", "Port- und Protokollliste für die Firewall"),
 "NET.4.2.A14": ("P", "P1", "Signalisierung nur TLS"),
 "NET.4.2.A15": ("P", "P5", "SRTP nach MS-SRTP (TR-02102-1 C.1)"),
 "APP.3.1.A1": ("P", "P1", "Web-Dienste nur nach Authentisierung (Web Ticket/Kerberos)"),
 "APP.3.1.A4": ("P", "P2", "Keine Fremdinhalte; ABS-Dateien nur aus eigener Erzeugung"),
 "APP.3.1.A7": ("P", "P1", "Ratenbegrenzung je Quelle und Konto"),
 "APP.3.1.A14": ("P", "P1", "Keine vertraulichen Daten in URLs oder Caches"),
 "APP.3.1.A8": ("P", "P0", "Architekturdoku"),
 "APP.3.1.A11": ("P", "P1", "Datenbank über TLS mit Zertifikat"),
 "APP.3.1.A12": ("P", "P1", "Sichere Voreinstellungen"),
 "APP.3.1.A21": ("P", "P1", "Strikte HTTP-Header, nur HTTPS"),
 "APP.3.1.A22": ("B", "P6", "Pentest durch den Betreiber; Hersteller unterstützt"),
 "APP.4.3.A16": ("P", "P1", "Datenbankverbindung nur TLS"),
 "APP.4.3.A19": ("P", "P1", "Nur vorbereitete Anweisungen, keine dynamischen Skripte"),
 "APP.4.3.A24": ("PB", "P2", "Geheimnisse anwendungsseitig verschlüsselt; Festplattenverschlüsselung Betreiber"),
 "APP.6.A6": ("P", "P6", "Herstellerdoku mit Sicherheitsempfehlungen"),
 "APP.6.A8": ("P", "P6", "Signierte, reproduzierbare Pakete"),
 "APP.6.A14": ("PB", "offen", "Zertifizierung des Produkts (z. B. BSZ/CC) – Entscheidung offen"),
 "CON.1.A1": ("PB", "P0", "Nur TR-02102-konforme Verfahren; Abweichungen in krypto-abgleich.md"),
 "CON.1.A4": ("PB", "P1", "Schlüsselverwaltung: Dateien 0600, HSM (PKCS#11) optional, Wechsel ohne Ausfall"),
 "CON.1.A5": ("P", "P1", "Schlüssel im Speicher nach Gebrauch überschreiben (zeroize)"),
 "CON.1.A10": ("PB", "P6", "Kryptokonzept: Herstellerteil liefern"),
 "CON.1.A15": ("P", "P1", "Verfahren konfigurierbar, schwache abschaltbar"),
 "CON.1.A19": ("PB", "P6", "Liste aller Krypto-Verfahren und Schlüssel des Produkts"),
 "CON.1.A20": ("P", "P6", "Signierte Pakete, Integritätsprüfung"),
 "OPS.1.1.3.A1": ("B", "-", ""),
 "OPS.1.1.5.A3": ("P", "P1", "Protokollierung einstellbar, strukturiert (journald/syslog)"),
 "OPS.1.1.5.A4": ("PB", "P1", "Zeitstempel UTC; Server warnt bei fehlender Zeitsynchronisation"),
 "OPS.1.1.5.A10": ("P", "P1", "Logs ohne Geheimnisse und Inhalte; Audit-Log verkettet"),
 "OPS.1.1.5.A11": ("P", "P1", "Ausführliche Sicherheitsereignisse zuschaltbar"),
 "OPS.1.1.5.A12": ("PB", "P1", "Übertragung an Sammler nur über TLS"),
 "ORP.4.A9": ("P", "P1", "Kerberos/TLS-DSK; keine eigenen Kennwörter im BSI-Profil"),
 "ORP.4.A10": ("P", "P1", "Admin-Rollen getrennt, mTLS"),
 "ORP.4.A13": ("P", "P1", "Kerberos (AES), Zertifikat; NTLM nicht im BSI-Profil"),
 "ORP.4.A14": ("P", "P1", "Absenderprüfung je Anfrage; Tests"),
 "ORP.4.A18": ("P", "P1", "AD/Kerberos als zentraler Dienst"),
 "ORP.4.A21": ("PB", "P1", "MFA über Zertifikat/Smartcard (PKINIT) bzw. Client-Zertifikat für Admins"),
 "ORP.4.A24": ("P", "P6", "Vier-Augen-Freigabe für kritische Admin-Änderungen"),
 "DER.1.A5": ("P", "P1", "Mitgelieferte Erkennung: Anmeldefehler, Lastspitzen, Protokollfehler"),
 "DER.1.A15": ("PB", "P1", "Strukturierte Ereignisse für SIEM"),
 "DER.1.A18": ("P", "P6", "Integritätsprüfung der Programmdateien"),
 "DER.4.A1": ("B", "P6", "Notfallhandbuch-Teil des Herstellers"),
 "CON.3.A1": ("B", "P6", "Sicherungs- und Wiederherstellungsverfahren dokumentiert"),
 "CON.3.A2": ("PB", "P6", "Verfahren im Betriebshandbuch: WAL-Archiv, Voll- und inkrementelle Basissicherung, Knotenzustand (SRV-SR-65)"),
 "CON.3.A5": ("PB", "P6", "Regelmäßige Sicherung mit PostgreSQL-Werkzeugen; Zeitplan und Ausführung beim Betreiber"),
 "CON.3.A13": ("PB", "P6", "AES-256 oder hybrides Post-Quanten-Verfahren; Chat-Schlüssel getrennt von der Datenbanksicherung (SRV-SR-16/65)"),
 "CON.3.A14": ("PB", "P6", "Schlüssel nur mit dem Schutz der Schlüssel, Prüfsummenliste je Sicherung"),
 "CON.3.A15": ("PB", "P6", "Wiederherstellung im Lab geübt und gemessen (Datenverlust, Clusterverlust, Knoten); Betreiber übt regelmäßig"),
 "SYS.1.1.A2": ("PB", "P1", "Admin-Zugang nur mTLS"),
 "SYS.1.1.A6": ("P", "P1", "Nur benötigte Ports"),
 "SYS.1.3.A10": ("P", "P1", "Ohne root, systemd-Härtung, seccomp"),
}
for b in ["SYS.1.1", "SYS.1.2", "SYS.1.3", "SYS.1.5", "NET.1.1", "CON.3", "DER.4", "OPS.1.1.3",
          "OPS.1.1.6", "APP.3.2", "APP.6", "APP.4.3", "ORP.4", "CON.2", "CON.1", "DER.1",
          "OPS.1.1.5", "APP.3.1", "APP.5.4", "NET.4.2"]:
    DEFAULT.setdefault(b, "B")

# Grundschutz++ (produktrelevante Anforderungen): ID -> (Zuständig, Phase, Umsetzung)
GSPP = {
 "ASST.2.4": ("P", "P6", "SBOM (CycloneDX) je Version"), "DEV.4.3": ("P", "P6", "SBOM je Version"),
 "SENS.2.3": ("P", "P1", "TLS/SRTP, Signaturen"), "SENS.7.11": ("P", "P4", "Aufzeichnung wird allen angezeigt"),
 "ARCH.8.3": ("P", "P3", "Mehrere Front-End-Knoten, PostgreSQL HA"), "ARCH.9.2": ("P", "P3", "DNS SRV, Partitionen"),
 "ARCH.9.3": ("PB", "P7", "Knoten hinzufügen ohne Ausfall"), "ARCH.9.4": ("B", "-", "nicht zutreffend"),
 "BER.3.7": ("P", "P1", "Kerberos-SSO"), "BER.3.8": ("P", "P1", "Neutrale Fehlermeldungen"),
 "BER.3.11": ("P", "P1", "Anmeldeversuchsgrenze je Konto und Quelle"), "BER.3.13": ("PB", "P2", "Clientseitig; Server begrenzt Sitzungsdauer"),
 "BER.3.25": ("PB", "P1", "Zertifikat (TLS-DSK) als Alternative"), "BER.4.6": ("P", "P1", "Nur Autodiscover ohne Anmeldung"),
 "BER.5.7": ("P", "P1", "Keine vorkonfigurierten Zugangsdaten"), "BER.5.8": ("PB", "P8", "Edge: MFA am Perimeter"),
 "BER.5.11": ("P", "P1", "Dienste je Benutzer/Gruppe freischaltbar"),
 "NOT.4.3": ("PB", "P6", "Sicherung: PostgreSQL PITR + Konfiguration + Schlüssel"), "NOT.4.17": ("PB", "P6", "Wiederherstellungstest dokumentiert"),
 "DET.3.1": ("P", "P1", "Sicherheits- und Audit-Log"), "DET.3.1.1": ("P", "P1", "Was/Wann/Wo je Ereignis"),
 "DET.3.1.2": ("P", "P1", "Admin-Aktionen im Audit-Log"), "DET.3.1.3": ("P", "P1", "Fehlerereignisse"),
 "DET.3.1.4": ("P", "P1", "Nutzungsmetriken ohne Personenbezug"), "DET.3.1.5": ("P", "P1", "SIP/Konferenz-Ereignisse"),
 "DET.4.6": ("PB", "P6", "Hinweise auf auffällige Nutzung (Rate, Fehlversuche)"), "DET.4.8": ("PB", "P6", "Zertifikatsablauf als Metrik"),
 "DET.4.14": ("P", "P1", "Health-/Ready-Endpunkte"), "DET.4.16": ("P", "P1", "Ressourcenmetriken"),
 "DET.4.17": ("P", "P3", "Kapazitätsmetriken je Knoten"), "DET.5.12": ("PB", "P6", "Versionsabfrage, Update-Hinweise"),
 "KONF.6.6": ("P", "P1", "Daten je Benutzer getrennt, Rechteprüfung"), "KONF.6.6.1": ("P", "offen", "Mandantenfähigkeit – Entscheidung offen"),
 "KONF.6.7": ("P", "P1", "Admin-Funktionen nur über Admin-API"), "KONF.6.8": ("P", "P1", "Webdienst ohne root"),
 "KONF.6.9": ("P", "P1", "Kein Code auslieferbar"), "KONF.6.10": ("P", "P1", "Keine Verzeichnislisten"),
 "KONF.6.11": ("P", "P5", "Uploads (Inhalte) begrenzt"), "KONF.6.12": ("P", "P4", "Moderation: Organisator/Referent"),
 "KONF.6.13": ("P", "P4", "Rechte je Konferenzrolle zur Laufzeit"), "KONF.8.2": ("PB", "P6", "Paketquelle, rollierende Updates"),
 "KONF.10.1": ("P", "P0", "Konfigurationsdatei mit sicheren Voreinstellungen"), "KONF.10.1.1": ("P", "P1", "Konfiguration versionierbar (Textdatei)"),
 "KONF.10.2": ("P", "P0", "Krypto nach TR-02102"), "KONF.10.3": ("P", "P1", "Keine Default-Zugangsdaten"),
 "KONF.10.4": ("P", "P1", "Dienste einzeln abschaltbar"), "KONF.10.5": ("P", "P1", "Konfigurationsprüfung beim Start"),
 "KONF.10.5.1": ("P", "P1", "Prüfbefehl für die Konfiguration"),
 "KONF.11.1": ("P", "P1", "Alles außer Autodiscover nur angemeldet"), "KONF.11.1.1": ("P", "P4", "Geplante Besprechungen: nur Eingeladene/Lobby"),
 "KONF.11.1.2": ("P", "P1", "Server prüft Zertifikate aller Gegenstellen"), "KONF.11.2": ("P", "P4", "Lobby"),
 "KONF.11.4": ("P", "P4", "Besprechungs-IDs mit ausreichender Entropie"), "KONF.11.5": ("P", "P1", "Keine anonymen Anschlüsse"),
 "KONF.11.6": ("P", "P1", "Übersicht angemeldeter Endpunkte (Admin-API)"), "KONF.11.7": ("P", "P1", "Nur benötigte Schnittstellen"),
 "KONF.11.7.2": ("P", "P1", "Nur interne Gegenstellen"), "KONF.11.7.2.1": ("P", "P1", "Föderation aus"),
 "KONF.11.8": ("P", "P2", "Ruhedaten verschlüsselt (Geheimnisse, Chatverläufe)"), "KONF.12.1": ("P", "P1", "Gehärtete Parser"),
 "KONF.12.1.10": ("P", "P1", "Strikte HTTP-Header"), "KONF.12.8": ("PB", "P4", "Clientseitig; Server-Richtlinie"),
 "KONF.12.9": ("P", "P4", "Aufzeichnung wird angezeigt"), "KONF.12.11": ("B", "-", "nicht vorgesehen"),
 "KONF.12.12": ("P", "P2", "Verbindungsprotokoll minimal, abschaltbar"), "KONF.13.1": ("PB", "P2", "Malware-Prüfschnittstelle für Dateien (offen)"),
 "KONF.13.2": ("P", "P1", "Absender aus der Anmeldung, nicht aus der Nachricht"), "KONF.14.1": ("P", "P1", "TLS überall"),
 "KONF.14.1.1": ("P", "P1", "Kein Klartext möglich"), "KONF.14.1.2": ("P", "offen", "Zielkonflikt Ende-zu-Ende (zielkonflikte.md)"),
 "KONF.14.5": ("P", "P1", "Zeitgrenzen für Verbindungen"), "KONF.15.1": ("P", "P1", "Speichergrenzen"),
 "KONF.15.2": ("P", "P1", "CPU-Grenzen je Prozess (systemd)"), "KONF.15.3": ("P", "P1", "DoS-Schutz: Raten, Grenzen, Lastabwurf"),
 "DEV.2.2": ("P", "P0", "Architekturdoku"), "DEV.2.3": ("P", "P1", "Ohne root"), "DEV.2.5": ("P", "P1", "Geheimnisse nur für den Dienst lesbar"),
 "DEV.2.6": ("P", "P1", "Fuzzing, Grenzen"), "DEV.2.6.1": ("P", "P1", "Eingabevalidierung"), "DEV.2.6.2": ("P", "P1", "Ausgabekodierung XML/HTTP"),
 "DEV.3.1": ("P", "P1", "SIPAE-Signaturen mit Sequenznummern"), "DEV.3.2": ("P", "P1", "Keine Panics, Fehler als Werte"),
 "DEV.3.3": ("P", "P1", "Fehlermeldungen ohne interne Daten"), "DEV.3.4": ("P", "P1", "Kein Kennwortspeicher im BSI-Profil; sonst Argon2"),
 "DEV.4.1": ("P", "P1", "Sicherheitsereignisse melden"), "DEV.4.2": ("P", "P0", "Abhängigkeiten minimal, geprüft (cargo-deny)"),
 "DEV.4.4": ("P", "P0", "Cargo.lock, Prüfsummen"), "DEV.4.5": ("P", "P6", "Abhängigkeits-Updates je Release"),
 "DEV.4.6": ("P", "P6", "Härtende Compiler-/Linker-Optionen"), "DEV.4.7": ("P", "P6", "Reproduzierbare Builds"),
 "DEV.4.8": ("P", "P1", "Keine Default-Zugangsdaten"), "DEV.4.9": ("P", "P0", "Security by Default"),
 "DEV.4.10": ("P", "P0", "git, signierte Commits"), "DEV.4.11": ("P", "P0", "Tests vor jedem Commit"),
 "DEV.5.1": ("P", "P6", "Supportzeitraum je Version festlegen"), "DEV.5.2": ("P", "P6", "Supportzeitraum veröffentlichen"),
 "DEV.5.3": ("P", "P6", "Signierte Pakete"), "DEV.7.2": ("P", "P1", "Zertifikatsablauf überwachen"),
}

def kompendium_text():
    txt = BSI / "kompendium.txt"
    if not txt.exists():
        subprocess.run(["pdftotext", "-layout", str(BSI / "IT_Grundschutz_Kompendium_Edition2023.pdf"), str(txt)], check=True)
    return txt.read_text(encoding="utf-8")

def anforderungen():
    pat = re.compile(r"^\s*((?:%s)\.A\d+)\s+(.+?)\s+\((B|S|H)\)" % "|".join(re.escape(b) for b in BAUSTEINE))
    seen = {}
    for line in kompendium_text().splitlines():
        m = pat.match(line)
        if m and m.group(1) not in seen:
            seen[m.group(1)] = (m.group(3), re.sub(r"\s+", " ", m.group(2)))
    return seen

def gspp_map():
    m = json.loads((BSI / "Stand-der-Technik-Bibliothek/control_layer/Mappings/IT-GS2023-zu-GSpp/ITGS-to-GS++-mapping_collection.json").read_text())["mapping-collection"]
    d = collections.defaultdict(set)
    for mp in m["mappings"]:
        for x in mp["maps"]:
            for s in x.get("sources", []):
                for t in x.get("targets", []):
                    d[re.sub(r"-UA\.\d+$", "", s["id-ref"])].add(t["id-ref"])
    return d

def gspp_catalog():
    c = json.loads((BSI / "Stand-der-Technik-Bibliothek/control_layer/Grundschutz++/Grundschutz++-resolved_catalog.json").read_text())["catalog"]
    out = {}
    def walk(g):
        for x in g.get("controls", []):
            lvl = next((p["value"] for p in x.get("props", []) if p["name"] == "sec_level"), "")
            out[x["id"]] = (lvl, x["title"])
            walk(x)
        for x in g.get("groups", []):
            walk(x)
    walk(c)
    return out

OWNER = {"P": "product", "B": "operator", "PB": "shared"}

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    mp = gspp_map()
    rows = ["id\tlevel\ttitle_de\towner\tphase\tproduct_measure\tgrundschutzpp"]
    n = collections.Counter()
    for rid, (stufe, titel) in anforderungen().items():
        if titel.upper().startswith("ENTFALLEN"):
            continue
        b = rid.rsplit(".A", 1)[0]
        z, ph, um = EINZELN.get(rid, (DEFAULT.get(b, "B"), "P6" if DEFAULT.get(b) == "P" else "-", ""))
        n[z] += 1
        rows.append("\t".join([rid, stufe, titel, OWNER[z], ph, um, ",".join(sorted(mp.get(rid, [])))]))
    (OUT / "kompendium-2023.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
    cat = gspp_catalog()
    g = ["id\tsec_level\ttitle_de\towner\tphase\tproduct_measure"]
    for gid, (z, ph, um) in GSPP.items():
        lvl, titel = cat.get(gid, ("?", "?"))
        g.append("\t".join([gid, lvl, titel, OWNER[z], ph, um]))
    (OUT / "grundschutz-plusplus.tsv").write_text("\n".join(g) + "\n", encoding="utf-8")
    print("Kompendium:", sum(n.values()), {OWNER[k]: v for k, v in n.items()}, "| Grundschutz++:", len(GSPP), file=sys.stderr)

if __name__ == "__main__":
    main()
