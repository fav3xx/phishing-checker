from flask import Flask, render_template, request
import re
from urllib.parse import urlparse

app = Flask(__name__)

def check_url(url):
    score = 0
    reasons = []

    if not url.startswith("http"):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    url_lower = url.lower()

    # 1. IP address instead of domain
    if re.match(r"^\d+\.\d+\.\d+\.\d+", domain):
        score += 30
        reasons.append("Uses IP address instead of a real domain name")

    # 2. Too many subdomains
    if domain.count(".") > 3:
        score += 20
        reasons.append("Too many subdomains")

    # 3. Suspicious words - COUNT EVERY WORD, no break
    suspicious = ["login", "verify", "secure", "account", "update", "confirm", "free", "money", "win", "prize", "gift", "suspended", "locked"]
    for word in suspicious:
        if word in url_lower:
            score += 15
            reasons.append(f"Contains suspicious word: '{word}'")

    # 4. @ in URL
    if "@" in url:
        score += 25
        reasons.append("Contains '@' - used to hide real destination")

    # 5. URL too long
    if len(url) > 75:
        score += 15
        reasons.append("URL too long - scammers hide things in long links")

    # 6. Brand impersonation - NOW INCLUDES PAYPAL + MORE
    brands = ["paypal", "google", "apple", "amazon", "facebook", "instagram", "tiktok", "gtbank", "opay", "palmpay", "firstbank", "accessbank", "zenithbank", "uba", "binance", "kuda"]
    for brand in brands:
        if brand in domain and domain != f"{brand}.com" and not domain.endswith(f".{brand}.com"):
            score += 30
            reasons.append(f"Maybe impersonating {brand} - not the official {brand}.com")
            break

    # 7. No HTTPS
    if not url.startswith("https"):
        score += 15
        reasons.append("No HTTPS - not secure")

    # 8. Risky endings scammers love
    risky_tlds = [".xyz", ".top", ".click", ".online", ".site", ".fun", ".buzz", ".shop", ".tk", ".ml"]
    for tld in risky_tlds:
        if domain.endswith(tld):
            score += 25
            reasons.append(f"Risky domain ending {tld} - often used by scammers")
            break

    # 9. Hyphens in domain - like paypal-login-verify
    if domain.count("-") >= 2:
        score += 20
        reasons.append("Too many hyphens in domain - common in fake sites")

    # Cap at 100
    if score > 100:
        score = 100

    # Verdicts
    if score >= 50:
        verdict = "HIGH RISK - Likely Phishing! Do NOT click!"
        color = "red"
    elif score >= 25:
        verdict = "SUSPICIOUS - Be careful, verify before clicking"
        color = "orange"
    else:
        verdict = "LOOKS SAFE - But still check carefully"
        color = "green"

    return verdict, color, score, reasons

@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    if request.method == "POST":
        url = request.form.get("url", "")
        verdict, color, score, reasons = check_url(url)
        result = {"url": url, "verdict": verdict, "color": color, "score": score, "reasons": reasons}
    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)    
