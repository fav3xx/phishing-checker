# 🛡️ SafeLink - Phishing Link Checker

**By Fav3xx | 200-Level Cybersecurity Project**

SafeLink is a web app that checks if a link is safe before you click it. It analyses the URL and gives a risk score from 0 to 100.

Live Demo: https://fav3xx-phishing-checker.onrender.com

## 🎯 Aim of Project
To protect users from phishing attacks by detecting suspicious links before they click them.

## ❓ What is Phishing?
Phishing is when scammers create fake websites that look like real ones (PayPal, GTBank, Opay) to steal passwords or money.

## ⚙️ How It Works
1. User pastes a link into SafeLink
2. SafeLink analyses the URL using 10+ security checks
3. It calculates a score and shows a verdict

## 🔍 Security Checks
- HTTPS & SSL Certificate Check - Does it use encryption and have a valid certificate?
- URL Shortener Check - Is it hiding behind bit.ly / tinyurl?
- Punycode / Lookalike Check - Is it using g00gle, paypa1, xn--?
- Brand Impersonation Check - Is it using PayPal / Google name in a fake domain?
- Suspicious TLD Check - Does it end with .xyz, .top, .tk?
- Suspicious Words Check - login, verify, urgent, free gift
- IP Address Check - Is it using an IP instead of a domain?
- Subdomain & Length Check - Too many subdomains or very long URL?

## 📊 Scoring System
- **0 - 39:** 🟢 LOOKS SAFE
- **40 - 69:** 🟠 SUSPICIOUS
- **70 - 100:** 🔴 HIGH RISK - Do not click

## 🧪 Test Results
| Test Link | Score | Verdict |
| :--- | :--- | :--- |
| google.com | 0/100 | LOOKS SAFE |
| bit.ly/free-paypal-gift | 41/100 | SUSPICIOUS |
| http://paypal-secure-login.xyz/verify | 100/100 | HIGH RISK |

## 🛠️ Technologies Used
- Python (Flask)
- HTML / CSS
- Render (Hosting)
- GitHub (Version Control)

## 🚀 How To Run Locally
```bash
pip install flask
python app.py
