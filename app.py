from flask import Flask, render_template, request
import re
import socket
import ssl
from urllib.parse import urlparse

app = Flask(__name__)

# Known URL shorteners scammers use to hide links
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "shorte.st", "cutt.ly", "rb.gy"]

# Trusted brands scammers impersonate
BRANDS = ["paypal", "google", "facebook", "amazon", "apple", "microsoft", "binance", "opay", "gtbank", "accessbank", "firstbank"]

def check_ssl(hostname):
    """Check if site has a valid SSL certificate. Returns True/False/None"""
    if not hostname:
        return None
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=3) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return True if cert else False
    except Exception:
        return False

def analyze_url(url):
    score = 0
    reasons = []
    url_lower = url.lower().strip()

    if not url_lower.startswith(("http://", "https://")):
        url = "https://" + url_lower
        url_lower = url.lower()

    try:
        parsed = urlparse(url_lower)
        domain = parsed.netloc.lower()
        # Remove port if present
        domain = domain.split(":")[0]
        path = parsed.path.lower()
        full = url_lower
    except Exception:
        domain = ""
        path = ""
        full = url_lower

    # 1. HTTPS CHECK
    if url_lower.startswith("https://"):
        score += 0
        reasons.append("✅ Uses HTTPS (encrypted connection)")
    else:
        score += 15
        reasons.append("⚠️ No HTTPS - connection is not encrypted")

    # 2. SSL CERTIFICATE CHECK (200-level)
    ssl_ok = check_ssl(domain) if domain else None
    if ssl_ok is True:
        reasons.append("✅ Has a valid SSL certificate")
    elif ssl_ok is False:
        score += 15
        reasons.append("⚠️ No valid SSL certificate / cannot verify certificate")

    # 3. URL SHORTENER CHECK (200-level)
    if any(s in domain for s in SHORTENERS):
        score += 25
        reasons.append("🚨 URL shortener detected - real destination is hidden (bit.ly / tinyurl)")

    # 4. PUNYCODE / LOOKALIKE CHECK (200-level)
    if "xn--" in domain:
        score += 25
        reasons.append("🚨 Punycode detected (xn--) - possible fake lookalike domain")
    if "@" in url_lower:
        score += 20
        reasons.append("🚨 Contains '@' - scammers use this to hide real domain")
    if re.search(r"(g00gle|paypa1|faceb00k|arnazon|micros0ft|app1e)", domain):
        score += 25
        reasons.append("🚨 Lookalike brand name detected (e.g. g00gle, paypa1)")

    # 5. SUSPICIOUS WORDS IN URL
    suspicious_words = ["login", "verify", "secure", "account", "update", "confirm", "free", "win", "gift", "urgent", "retrait", "envoi", "confirmation", "suspended", "unlock"]
    for word in suspicious_words:
        if word in full:
            score += 8
            reasons.append(f"⚠️ Suspicious word found: '{word}'")

    # 6. BRAND + SUSPICIOUS TLD / SUBDOMAIN
    for brand in BRANDS:
        if brand in domain and not domain.endswith(f"{brand}.com") and not domain.endswith(f".{brand}.com"):
            # e.g. paypal-secure.xyz
            if brand in domain:
                score += 20
                reasons.append(f"🚨 Brand '{brand}' used in suspicious domain - possible impersonation")
                break

    # 7. SUSPICIOUS TLD
    suspicious_tlds = [".xyz", ".top", ".club", ".online", ".site", ".fun", ".buzz", ".tk", ".ml", ".ga"]
    for tld in suspicious_tlds:
        if domain.endswith(tld):
            score += 20
            reasons.append(f"⚠️ Suspicious domain ending: {tld} - often used by scammers")
            break

    # 8. TOO MANY SUBDOMAINS / LONG URL
    if domain.count(".") >= 3:
        score += 10
        reasons.append("⚠️ Too many subdomains - often used to hide real site")
    if len(url) > 75:
        score += 10
        reasons.append("⚠️ Very long URL - often used to hide malicious link")

    # 9. IP ADDRESS INSTEAD OF DOMAIN
    if re.match(r"^\d+\.\d+\.\d+\.\d+$", domain):
        score += 25
        reasons.append("🚨 Uses IP address instead of domain name - very suspicious")

    # 10. DASHES / NUMBERS IN DOMAIN
    if domain.count("-") >= 2:
        score += 10
        reasons.append("⚠️ Many dashes in domain - common in phishing sites")

    # Cap score
    score = min(score, 100)

    if score >= 70:
        verdict = "HIGH RISK"
        color = "red"
    elif score >= 40:
        verdict = "SUSPICIOUS"
        color = "orange"
    else:
        verdict = "LOOKS SAFE"
        color = "green"

    return score, verdict, color, reasons

@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            score, verdict, color, reasons = analyze_url(url)
            result = {"url": url, "score": score, "verdict": verdict, "color": color, "reasons": reasons}
    return render_template("index.html", result=result)

@app.route("/how-it-works")
def how_it_works():
    return render_template("how.html")

if __name__ == "__main__":
    app.run(debug=True)
