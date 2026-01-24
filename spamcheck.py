import imaplib
import email
from email.header import decode_header
import json
import requests
import sys
import io
import codecs
from datetime import date
from pathlib import Path

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")


def encode_imap_folder(folder_name):
    """Encode folder name to IMAP modified UTF-7."""
    result = []
    non_ascii = []

    def flush_non_ascii():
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


def load_config():
    config_path = Path(__file__).parent / "config.json"
    if not config_path.exists():
        print("FEHLER: config.json nicht gefunden.")
        print("Kopiere config.example.json zu config.json und trage deine Daten ein.")
        sys.exit(1)
    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def decode_mime_header(header):
    if header is None:
        return ""
    decoded_parts = decode_header(header)
    result = []
    for part, charset in decoded_parts:
        if isinstance(part, bytes):
            result.append(part.decode(charset or "utf-8", errors="replace"))
        else:
            result.append(part)
    return " ".join(result)


def extract_body(msg):
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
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
    # Auf 1000 Zeichen begrenzen
    return body[:1000]


def is_whitelisted(sender, whitelist):
    sender_lower = sender.lower()
    for entry in whitelist:
        if entry.lower() in sender_lower:
            return True
    return False


def classify_email(subject, sender, body, config):
    ollama_url = config["ollama"]["url"]
    model = config["ollama"]["model"]

    prompt = f"""Analysiere die folgende E-Mail und entscheide ob es SPAM oder HAM (kein Spam) ist.
Antworte NUR mit dem Wort "SPAM" oder "HAM". Keine weitere Erklaerung.

Von: {sender}
Betreff: {subject}
Inhalt: {body}

Antwort:"""

    try:
        response = requests.post(
            f"{ollama_url}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
            },
            timeout=60,
        )
        response.raise_for_status()
        result = response.json()["response"].strip().upper()
        return "SPAM" in result
    except requests.RequestException as e:
        print(f"  Ollama-Fehler: {e}")
        return False


def move_email(imap, uid, target_folder):
    result = imap.uid("COPY", uid, target_folder)
    if result[0] == "OK":
        imap.uid("STORE", uid, "+FLAGS", "(\\Deleted)")
        imap.expunge()
        return True
    return False


def ensure_folder_exists(imap, folder_name):
    result = imap.list('""', folder_name)
    if result[0] == "OK" and result[1] != [None]:
        return
    imap.create(folder_name)
    imap.subscribe(folder_name)
    print(f"Ordner '{folder_name}' erstellt.")


def main():
    config = load_config()

    imap_cfg = config["imap"]
    source_folder = encode_imap_folder(config["folders"]["source"])
    spam_folder = encode_imap_folder(config["folders"]["spam"])

    print(f"Verbinde mit {imap_cfg['server']}...")
    imap = imaplib.IMAP4_SSL(imap_cfg["server"], imap_cfg["port"])
    imap.login(imap_cfg["email"], imap_cfg["password"])
    print("Angemeldet.")

    ensure_folder_exists(imap, spam_folder)

    imap.select(source_folder)

    today = date.today().strftime("%d-%b-%Y")
    status, messages = imap.uid("SEARCH", None, f'(SINCE "{today}")')

    if status != "OK" or not messages[0]:
        print("Keine neuen Mails von heute gefunden.")
        imap.logout()
        return

    uids = messages[0].split()
    print(f"{len(uids)} Mail(s) von heute gefunden.")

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

        print(f"\nPruefe: {subject}")
        print(f"  Von: {sender}")

        whitelist = config.get("whitelist", [])
        if is_whitelisted(sender, whitelist):
            print("  -> Whitelist (uebersprungen)")
            continue

        is_spam = classify_email(subject, sender, body, config)

        if is_spam:
            print(f"  -> SPAM erkannt, verschiebe nach '{spam_folder}'...")
            if move_email(imap, uid, spam_folder):
                spam_count += 1
                print("  -> Verschoben.")
            else:
                print("  -> Fehler beim Verschieben!")
        else:
            print("  -> HAM (kein Spam)")

    print(f"\nFertig. {spam_count} von {len(uids)} Mail(s) als Spam verschoben.")
    imap.logout()


if __name__ == "__main__":
    main()
