"""
AI-basierter Spamfilter für IMAP-Postfächer.

Dieses Modul prüft E-Mails eines IMAP-Postfachs mit Hilfe eines lokalen
Ollama-LLM auf Spam und verschiebt erkannte Spam-Mails automatisch
in einen konfigurierbaren Ordner.

Verwendung:
    python spamcheck.py

Konfiguration:
    Die Einstellungen werden aus config.json geladen.
    Siehe config.example.json für die Struktur.
"""

from __future__ import annotations

import codecs
import email
import imaplib
import io
import json
import logging
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date
from email.header import decode_header
from email.message import Message
from enum import Enum
from pathlib import Path
from typing import Generator

import requests

# =============================================================================
# Konstanten
# =============================================================================

BODY_MAX_LENGTH = 1000
REQUEST_TIMEOUT_CLASSIFY = 60
REQUEST_TIMEOUT_UNLOAD = 10
LOG_SEPARATOR = "=" * 50

# =============================================================================
# Logging-Konfiguration
# =============================================================================

LOG_PATH = Path(__file__).parent / "spamcheck.log"
LOG_FORMAT = "%(asctime)s - %(levelname)s - %(message)s"


def setup_logging() -> logging.Logger:
    """
    Richtet das Logging für Datei und Konsole ein.

    Returns:
        Konfigurierter Logger für das Modul.
    """
    logger = logging.getLogger(__name__)
    logger.setLevel(logging.INFO)

    formatter = logging.Formatter(LOG_FORMAT)

    file_handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    stream_handler = logging.StreamHandler(
        io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    )
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    return logger


log = setup_logging()
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


# =============================================================================
# Enums
# =============================================================================


class Classification(Enum):
    """Klassifikationsergebnis einer E-Mail."""

    SPAM = "SPAM"
    HAM = "HAM"


# =============================================================================
# Konfiguration (Dataclasses)
# =============================================================================


@dataclass(frozen=True)
class ImapConfig:
    """IMAP-Server-Konfiguration."""

    server: str
    port: int
    email: str
    password: str


@dataclass(frozen=True)
class OllamaConfig:
    """Ollama-API-Konfiguration."""

    url: str
    model: str


@dataclass(frozen=True)
class FolderConfig:
    """E-Mail-Ordner-Konfiguration."""

    source: str
    spam: str


@dataclass(frozen=True)
class Config:
    """Gesamtkonfiguration der Anwendung."""

    imap: ImapConfig
    ollama: OllamaConfig
    folders: FolderConfig
    whitelist: list[str]

    @classmethod
    def from_file(cls, path: Path) -> Config:
        """
        Lädt die Konfiguration aus einer JSON-Datei.

        Args:
            path: Pfad zur Konfigurationsdatei.

        Returns:
            Konfigurationsobjekt mit allen Einstellungen.

        Raises:
            SystemExit: Wenn die Datei nicht existiert.
        """
        if not path.exists():
            log.error("config.json nicht gefunden.")
            log.error("Kopiere config.example.json zu config.json und trage deine Daten ein.")
            sys.exit(1)

        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

        return cls(
            imap=ImapConfig(**data["imap"]),
            ollama=OllamaConfig(**data["ollama"]),
            folders=FolderConfig(**data["folders"]),
            whitelist=data.get("whitelist", []),
        )


# =============================================================================
# IMAP-Hilfsfunktionen
# =============================================================================


def encode_imap_folder(folder_name: str) -> str:
    """
    Kodiert einen Ordnernamen in IMAP Modified UTF-7.

    IMAP verwendet eine spezielle Variante von UTF-7 für Ordnernamen
    mit Nicht-ASCII-Zeichen (RFC 3501).

    Args:
        folder_name: Der zu kodierende Ordnername.

    Returns:
        Der im IMAP Modified UTF-7 kodierte Ordnername.

    Example:
        >>> encode_imap_folder("Gelöschte Objekte")
        'Gel&APY-schte Objekte'
    """
    result: list[str] = []
    non_ascii: list[str] = []

    def flush_non_ascii() -> None:
        if non_ascii:
            encoded = "".join(non_ascii).encode("utf-16-be")
            b64 = codecs.encode(encoded, "base64").decode("ascii").rstrip("\n=")
            b64 = b64.replace("/", ",")
            result.append("&" + b64 + "-")
            non_ascii.clear()

    for char in folder_name:
        if char == "&":
            flush_non_ascii()
            result.append("&-")
        elif 0x20 <= ord(char) <= 0x7E:
            flush_non_ascii()
            result.append(char)
        else:
            non_ascii.append(char)

    flush_non_ascii()
    return "".join(result)


@contextmanager
def imap_connection(config: ImapConfig) -> Generator[imaplib.IMAP4_SSL, None, None]:
    """
    Context Manager für eine IMAP-SSL-Verbindung.

    Stellt eine Verbindung zum IMAP-Server her und meldet sich an.
    Beim Verlassen des Context-Blocks wird die Verbindung ordnungsgemäß
    geschlossen.

    Args:
        config: IMAP-Konfiguration mit Server, Port und Anmeldedaten.

    Yields:
        Authentifizierte IMAP-Verbindung.

    Example:
        >>> with imap_connection(imap_cfg) as imap:
        ...     imap.select("INBOX")
    """
    log.info(f"Verbinde mit {config.server}...")
    imap = imaplib.IMAP4_SSL(config.server, config.port)
    imap.login(config.email, config.password)
    log.info("Angemeldet.")

    try:
        yield imap
    finally:
        imap.logout()


def ensure_folder_exists(imap: imaplib.IMAP4_SSL, folder_name: str) -> None:
    """
    Stellt sicher, dass ein IMAP-Ordner existiert.

    Prüft ob der Ordner vorhanden ist und erstellt ihn bei Bedarf.

    Args:
        imap: Aktive IMAP-Verbindung.
        folder_name: Name des Ordners (bereits IMAP-kodiert).
    """
    result = imap.list('""', folder_name)
    if result[0] == "OK" and result[1] != [None]:
        return

    imap.create(folder_name)
    imap.subscribe(folder_name)
    log.info(f"Ordner '{folder_name}' erstellt.")


def move_email(imap: imaplib.IMAP4_SSL, uid: bytes, target_folder: str) -> bool:
    """
    Verschiebt eine E-Mail in einen anderen Ordner.

    Kopiert die E-Mail in den Zielordner, markiert sie als gelöscht
    und entfernt sie aus dem Quellordner.

    Args:
        imap: Aktive IMAP-Verbindung.
        uid: UID der zu verschiebenden E-Mail.
        target_folder: Zielordner (bereits IMAP-kodiert).

    Returns:
        True bei Erfolg, False bei Fehler.
    """
    result = imap.uid("COPY", uid, target_folder)
    if result[0] == "OK":
        imap.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
        imap.expunge()
        return True
    return False


# =============================================================================
# E-Mail-Verarbeitung
# =============================================================================


def decode_mime_header(header: str | None) -> str:
    """
    Dekodiert einen MIME-kodierten E-Mail-Header.

    E-Mail-Header können verschiedene Zeichensätze und Kodierungen
    enthalten (RFC 2047). Diese Funktion dekodiert sie in Unicode.

    Args:
        header: Der zu dekodierende Header-Wert.

    Returns:
        Der dekodierte Header als Unicode-String.
        Leerer String wenn header None ist.

    Example:
        >>> decode_mime_header("=?UTF-8?B?SGFsbG8gV2VsdA==?=")
        'Hallo Welt'
    """
    if header is None:
        return ""

    decoded_parts = decode_header(header)
    result: list[str] = []

    for part, charset in decoded_parts:
        if isinstance(part, bytes):
            try:
                result.append(part.decode(charset or "utf-8", errors="replace"))
            except (LookupError, UnicodeDecodeError):
                result.append(part.decode("utf-8", errors="replace"))
        else:
            result.append(part)

    return " ".join(result)


def extract_body(msg: Message) -> str:
    """
    Extrahiert den Textinhalt einer E-Mail.

    Bei Multipart-Mails wird der erste text/plain-Teil verwendet.
    Der Inhalt wird auf BODY_MAX_LENGTH Zeichen begrenzt.

    Args:
        msg: Das E-Mail-Message-Objekt.

    Returns:
        Der extrahierte Textinhalt (max. BODY_MAX_LENGTH Zeichen).
    """
    body = ""

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    body = payload.decode(charset, errors="replace")
                    break
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            charset = msg.get_content_charset() or "utf-8"
            body = payload.decode(charset, errors="replace")

    return body[:BODY_MAX_LENGTH]


def is_whitelisted(sender: str, whitelist: list[str]) -> bool:
    """
    Prüft ob ein Absender auf der Whitelist steht.

    Die Prüfung ist case-insensitive und erlaubt Teilübereinstimmungen.

    Args:
        sender: E-Mail-Adresse oder Name des Absenders.
        whitelist: Liste von Whitelist-Einträgen.

    Returns:
        True wenn der Absender gewhitelistet ist.

    Example:
        >>> is_whitelisted("Max <max@example.com>", ["example.com"])
        True
    """
    sender_lower = sender.lower()
    return any(entry.lower() in sender_lower for entry in whitelist)


# =============================================================================
# Ollama-Integration
# =============================================================================


def classify_email(subject: str, sender: str, body: str, config: OllamaConfig) -> Classification:
    """
    Klassifiziert eine E-Mail mit dem Ollama-LLM als Spam oder Ham.

    Sendet die E-Mail-Daten an das konfigurierte Ollama-Model und
    interpretiert die Antwort.

    Args:
        subject: Betreff der E-Mail.
        sender: Absender der E-Mail.
        body: Textinhalt der E-Mail.
        config: Ollama-Konfiguration.

    Returns:
        Classification.SPAM oder Classification.HAM.
        Bei Fehlern wird HAM zurückgegeben (fail-safe).
    """
    prompt = f"""Analysiere die folgende E-Mail und entscheide ob es SPAM oder HAM (kein Spam) ist.
Antworte NUR mit dem Wort "SPAM" oder "HAM". Keine weitere Erklaerung.

Von: {sender}
Betreff: {subject}
Inhalt: {body}

Antwort:"""

    try:
        response = requests.post(
            f"{config.url}/api/generate",
            json={
                "model": config.model,
                "prompt": prompt,
                "stream": False,
            },
            timeout=REQUEST_TIMEOUT_CLASSIFY,
        )
        response.raise_for_status()

        result = response.json()["response"].strip().upper()
        return Classification.SPAM if "SPAM" in result else Classification.HAM

    except requests.RequestException as e:
        log.error(f"Ollama-Fehler: {e}")
        return Classification.HAM


def unload_model(config: OllamaConfig) -> None:
    """
    Entlädt das Ollama-Model aus dem GPU-/CPU-Speicher.

    Wird nach Abschluss der Verarbeitung aufgerufen um Ressourcen
    freizugeben.

    Args:
        config: Ollama-Konfiguration.
    """
    try:
        requests.post(
            f"{config.url}/api/generate",
            json={"model": config.model, "keep_alive": 0},
            timeout=REQUEST_TIMEOUT_UNLOAD,
        )
        log.info(f"Model '{config.model}' aus dem Speicher entladen.")
    except requests.RequestException:
        pass


# =============================================================================
# Hauptprogramm
# =============================================================================


class SpamChecker:
    """
    Hauptklasse für die Spam-Prüfung eines IMAP-Postfachs.

    Diese Klasse koordiniert den gesamten Workflow:
    1. Verbindung zum IMAP-Server
    2. Abruf der heutigen E-Mails
    3. Klassifikation jeder E-Mail
    4. Verschieben von Spam in den Spam-Ordner

    Attributes:
        config: Die Anwendungskonfiguration.

    Example:
        >>> config = Config.from_file(Path("config.json"))
        >>> checker = SpamChecker(config)
        >>> checker.run()
    """

    def __init__(self, config: Config) -> None:
        """
        Initialisiert den SpamChecker.

        Args:
            config: Die Anwendungskonfiguration.
        """
        self.config = config
        self._spam_folder = encode_imap_folder(config.folders.spam)
        self._source_folder = encode_imap_folder(config.folders.source)

    def run(self) -> None:
        """
        Führt die Spam-Prüfung durch.

        Verbindet sich mit dem IMAP-Server, prüft alle E-Mails von heute
        und verschiebt erkannte Spam-Mails.
        """
        log.info(LOG_SEPARATOR)
        log.info("Spamcheck gestartet")

        with imap_connection(self.config.imap) as imap:
            ensure_folder_exists(imap, self._spam_folder)
            imap.select(self._source_folder)

            uids = self._fetch_todays_emails(imap)
            if not uids:
                log.info("Keine neuen Mails von heute gefunden.")
                return

            log.info(f"{len(uids)} Mail(s) von heute gefunden.")
            spam_count = self._process_emails(imap, uids)
            log.info(f"Fertig. {spam_count} von {len(uids)} Mail(s) als Spam verschoben.")

        unload_model(self.config.ollama)

    def _fetch_todays_emails(self, imap: imaplib.IMAP4_SSL) -> list[bytes]:
        """
        Ruft die UIDs aller E-Mails von heute ab.

        Args:
            imap: Aktive IMAP-Verbindung.

        Returns:
            Liste der UIDs der heutigen E-Mails.
        """
        today = date.today().strftime("%d-%b-%Y")
        status, messages = imap.uid("SEARCH", None, f'(SINCE "{today}")')

        if status != "OK" or not messages[0]:
            return []

        return messages[0].split()

    def _process_emails(self, imap: imaplib.IMAP4_SSL, uids: list[bytes]) -> int:
        """
        Verarbeitet eine Liste von E-Mails.

        Args:
            imap: Aktive IMAP-Verbindung.
            uids: Liste der zu prüfenden E-Mail-UIDs.

        Returns:
            Anzahl der als Spam verschobenen E-Mails.
        """
        spam_count = 0

        for uid in uids:
            status, msg_data = imap.uid("FETCH", uid, "(RFC822)")
            if status != "OK":
                continue

            raw_email = msg_data[0][1]
            msg = email.message_from_bytes(raw_email)

            subject = decode_mime_header(msg["Subject"])
            sender = decode_mime_header(msg["From"])
            body = extract_body(msg)

            log.info(f"Pruefe: {subject}")
            log.info(f"  Von: {sender}")

            if is_whitelisted(sender, self.config.whitelist):
                log.info("  -> Whitelist (uebersprungen)")
                continue

            classification = classify_email(subject, sender, body, self.config.ollama)

            if classification == Classification.SPAM:
                log.info(f"  -> SPAM erkannt, verschiebe nach '{self._spam_folder}'...")
                if move_email(imap, uid, self._spam_folder):
                    spam_count += 1
                    log.info("  -> Verschoben.")
                else:
                    log.error("  -> Fehler beim Verschieben!")
            else:
                log.info("  -> HAM (kein Spam)")

        return spam_count


def main() -> None:
    """Einstiegspunkt der Anwendung."""
    config_path = Path(__file__).parent / "config.json"
    config = Config.from_file(config_path)

    checker = SpamChecker(config)
    checker.run()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log.exception(f"Unerwarteter Fehler: {e}")
