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
    if re.match(r"^\d+\.\d+\.\d+\.\d+", domain):
        score += 30
        reasons.append("Uses IP address instead of domain name - scammers do this")
    if domain.count(".") > 3:
        score += 20
        reasons.append("Too many subdomains")
    suspicious = ["login", "verify", "secure", "account", "update", "free", "win", "gift"]
    for word in suspicious:
        if word in url.lower():
            score += 10
            reasons.append(f"Contains suspicious word: '{word}'")
            break
    if "@" in url:
        score += 25
        reasons.append("Contains '@' - used to hide real website")
    if len(url) > 75:
        score += 15
        reasons.append("URL too long - scammers hide bad links")
    brands = ["gtbank", "opay", "palmpay", "firstbank", "accessbank", "binance", "facebook"]
    for brand in brands:
        if brand in domain and domain != f"{brand}.com" and domain != f"{brand}.ng":
            score += 30
            reasons.append(f"Maybe impersonating {brand} - check spelling well")
            break
    if not url.startswith("https"):
        score += 10
        reasons.append("No HTTPS - not secure")
    if score >= 50:
        verdict = "HIGH RISK - Likely Phishing! No click am!"
        color = "red"
    elif score >= 25:
        verdict = "SUSPICIOUS - Be careful, verify before you click"
        color = "orange"
    else:
        verdict = "LOOKS SAFE - But still check well"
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
