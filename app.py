import os
import re
import hmac
import hashlib
import logging
import sqlite3
from urllib.parse import urlparse

import requests
from flask import Flask, request, jsonify

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB webhook limit
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))

WA_ACCESS_TOKEN = os.getenv("WA_ACCESS_TOKEN", "").strip()
WA_PHONE_NUMBER_ID = os.getenv("WA_PHONE_NUMBER_ID", "").strip()
WA_VERIFY_TOKEN = os.getenv("WA_VERIFY_TOKEN", "").strip()
WA_APP_SECRET = os.getenv("WA_APP_SECRET", "").strip()
GRAPH_API_VERSION = os.getenv("GRAPH_API_VERSION", "v26.0").strip()
ADMIN_NUMBER = re.sub(r"\D", "", os.getenv("ADMIN_NUMBER", ""))
DATABASE_PATH = os.getenv("DATABASE_PATH", "/tmp/antivirus_pro.sqlite3")


def db_connection():
    conn = sqlite3.connect(DATABASE_PATH, timeout=10)
    conn.execute("CREATE TABLE IF NOT EXISTS processed_messages (message_id TEXT PRIMARY KEY)")
    return conn


def already_processed(message_id):
    if not message_id:
        return False
    try:
        with db_connection() as conn:
            conn.execute("INSERT INTO processed_messages(message_id) VALUES (?)", (message_id,))
        return False
    except sqlite3.IntegrityError:
        return True
    except sqlite3.Error:
        app.logger.exception("Could not store message ID")
        # Do not silently discard a message if the local DB is unavailable.
        return False


def verify_signature(raw_body):
    if not WA_APP_SECRET:
        app.logger.error("WA_APP_SECRET is not configured")
        return False
    supplied = request.headers.get("X-Hub-Signature-256", "")
    if not supplied.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        WA_APP_SECRET.encode("utf-8"), raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(supplied, expected)


def send_text(to, body):
    if not WA_ACCESS_TOKEN or not WA_PHONE_NUMBER_ID:
        app.logger.error("WhatsApp credentials are missing")
        return False

    endpoint = (
        f"https://graph.facebook.com/{GRAPH_API_VERSION}/"
        f"{WA_PHONE_NUMBER_ID}/messages"
    )
    headers = {
        "Authorization": f"Bearer {WA_ACCESS_TOKEN}",
        "Content-Type": "application/json",
    }
    payload = {
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": to,
        "type": "text",
        "text": {"preview_url": False, "body": body[:4000]},
    }
    try:
        response = requests.post(endpoint, headers=headers, json=payload, timeout=20)
        if not response.ok:
            app.logger.error("WhatsApp API error %s: %s", response.status_code, response.text[:500])
            return False
        return True
    except requests.RequestException:
        app.logger.exception("WhatsApp API request failed")
        return False


def main_menu():
    return (
        "🛡️ ANTIVIRUS PRO V2\n\n"
        "अपना विकल्प चुनें / Choose an option:\n"
        "1 - Suspicious link check\n"
        "2 - Scam message check\n"
        "3 - Android security tips\n"
        "4 - Privacy checklist\n"
        "5 - Help\n\n"
        "किसी भी समय MENU लिखें। Hindi या English दोनों चलेंगे।"
    )


def inspect_url(message):
    match = re.search(r"(?:https?://|www\.)[^\s<>\"]+", message, re.IGNORECASE)
    if not match:
        return "कृपया पूरा link भेजें, जैसे https://example.com"

    raw_url = match.group(0).rstrip(".,!?;:)]}")
    candidate = raw_url if raw_url.lower().startswith(("http://", "https://")) else "https://" + raw_url

    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return "⚠️ URL समझ नहीं आया। इसे न खोलें; सही link भेजें।"

        flags = []
        if parsed.scheme != "https":
            flags.append("HTTPS नहीं है")
        if "@" in parsed.netloc:
            flags.append("URL में @ character है")
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            flags.append("IP address को domain की जगह इस्तेमाल किया गया है")
        if host.startswith("xn--") or ".xn--" in host:
            flags.append("Punycode domain है; spelling ध्यान से जाँचें")
        if len(host) > 45:
            flags.append("Domain असामान्य रूप से लंबा है")
        if host.count("-") >= 4:
            flags.append("Domain में कई hyphens हैं")
        if host.startswith(("login-", "secure-", "verify-")):
            flags.append("Domain में login/secure/verify जैसा शब्द है")

        if flags:
            return (
                "⚠️ संभावित जोखिम के संकेत मिले:\n• " + "\n• ".join(flags)
                + "\n\nयह केवल basic heuristic जाँच है, malware verdict नहीं।"
                " Link न खोलें और OTP/password/UPI PIN साझा न करें।"
            )
        return (
            "ℹ️ इस basic check में कोई स्पष्ट red flag नहीं मिला।\n"
            "इसका मतलब यह नहीं कि link सुरक्षित है। Unknown link न खोलें;"
            " login, OTP या payment details साझा न करें।"
        )
    except (ValueError, UnicodeError):
        return "⚠️ Link जाँचा नहीं जा सका। इसे न खोलें और निजी जानकारी साझा न करें।"


def inspect_message(message):
    indicators = [
        ("OTP/PIN/password/CVV माँगना", r"\b(otp|pin|password|cvv)\b"),
        ("तुरंत भुगतान या account बंद करने की धमकी", r"(urgent|immediately|account.{0,20}(block|suspend)|तुरंत|अभी.{0,15}भुगतान)"),
        ("इनाम/लॉटरी का लालच", r"(lottery|winner|prize|free gift|इनाम|लॉटरी)"),
        ("संदिग्ध link", r"https?://|www\."),
        ("Remote access app / screen sharing", r"(anydesk|teamviewer|remote access|screen sharing)"),
        ("अनजान UPI/payment पर दबाव", r"(upi pin|collect request|payment request|scan.{0,10}qr)"),
    ]
    found = [label for label, pattern in indicators if re.search(pattern, message, re.IGNORECASE)]
    if found:
        return (
            "⚠️ इस message में scam के संकेत हो सकते हैं:\n• " + "\n• ".join(found)
            + "\n\nOTP, UPI PIN, CVV या password कभी साझा न करें।"
            " Sender को official channel से verify करें।"
        )
    return (
        "इस message में हमारे basic rules से कोई साफ संकेत नहीं मिला।"
        " यह प्रमाण नहीं कि message असली है। Sender को अलग से verify करें।"
    )


def android_tips():
    return (
        "📱 ANDROID SECURITY TIPS\n"
        "1. Google Play Protect scan चलाएँ।\n"
        "2. अनजान वेबसाइट से APK install न करें।\n"
        "3. Accessibility और Device admin permissions जाँचें।\n"
        "4. Android और apps update रखें।\n"
        "5. अनजान apps की permissions बंद करें।\n"
        "6. OTP/PIN किसी को न दें।"
    )


def privacy_checklist():
    return (
        "🔐 PRIVACY CHECKLIST\n"
        "• App permissions review करें।\n"
        "• अनजान VPN/APK हटाएँ।\n"
        "• WhatsApp two-step verification चालू करें।\n"
        "• Google Account में signed-in devices देखें।\n"
        "• मजबूत screen lock रखें।\n"
        "• सार्वजनिक Wi-Fi पर banking न करें।"
    )


def reply_for(sender, incoming):
    text = (incoming or "").strip()
    low = text.lower()

    if low in {"hi", "hello", "hey", "start", "menu", "नमस्ते", "हेलो", "0"}:
        return main_menu()
    if low in {"1", "link", "check link", "लिंक"}:
        return "जिस link की जाँच करनी है, उसे पूरा भेजें। अनजान link अभी न खोलें।"
    if low in {"2", "message", "check message", "मैसेज"}:
        return "संदिग्ध message यहाँ paste करें। OTP/password/फोन नंबर जैसी निजी जानकारी हटाकर भेजें।"
    if low in {"3", "android", "security", "सुरक्षा"}:
        return android_tips()
    if low in {"4", "privacy", "प्राइवेसी"}:
        return privacy_checklist()
    if low in {"5", "help", "मदद"}:
        return main_menu()

    if low.startswith("admin"):
        if ADMIN_NUMBER and sender == ADMIN_NUMBER:
            return (
                "🔧 ADMIN STATUS\n"
                "Bot: online\n"
                f"WhatsApp credentials: {'configured' if WA_ACCESS_TOKEN and WA_PHONE_NUMBER_ID else 'missing'}\n"
                f"Webhook secret: {'configured' if WA_APP_SECRET else 'missing'}\n"
                "Admin panel: basic status only; user management commands are not enabled."
            )
        return "यह command केवल configured admin number के लिए है।"

    if re.search(r"(?:https?://|www\.)", text, re.IGNORECASE):
        return inspect_url(text)
    if len(text) >= 12:
        return inspect_message(text)
    return main_menu()


@app.get("/")
def home():
    return "Antivirus PRO V2 is running.", 200


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "Antivirus PRO V2"}), 200


@app.get("/webhook")
def verify_webhook():
    mode = request.args.get("hub.mode", "")
    token = request.args.get("hub.verify_token", "")
    challenge = request.args.get("hub.challenge", "")
    if WA_VERIFY_TOKEN and mode == "subscribe" and hmac.compare_digest(token, WA_VERIFY_TOKEN):
        return challenge, 200
    return "Forbidden", 403


@app.post("/webhook")
def webhook():
    raw_body = request.get_data(cache=True)
    if not verify_signature(raw_body):
        return "Invalid signature", 403

    data = request.get_json(silent=True) or {}
    try:
        for entry in data.get("entry", []):
            for change in entry.get("changes", []):
                value = change.get("value", {})
                for message in value.get("messages", []):
                    message_id = message.get("id", "")
                    if already_processed(message_id):
                        continue
                    sender = re.sub(r"\D", "", message.get("from", ""))
                    if not sender:
                        continue
                    if message.get("type") == "text":
                        incoming = message.get("text", {}).get("body", "")
                        send_text(sender, reply_for(sender, incoming))
                    else:
                        send_text(sender, "कृपया text भेजें या menu के लिए HI लिखें।")
    except Exception:
        app.logger.exception("Webhook processing error")
        # Return 200 after a valid webhook to avoid endless provider retries.
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "10000"))
    app.run(host="0.0.0.0", port=port)
