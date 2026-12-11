# 🔐 Cloud Security Toolkit

A simple full-stack project demonstrating how to **secure cloud infrastructure**.
Frontend: HTML/CSS/JavaScript | Backend: Python Flask + SQLite

## Features
| Feature | Cloud security concept |
|---|---|
| Register/Login, hashed passwords, token auth | Identity & Access Management (IAM) |
| Account lockout after 5 failed logins | Brute-force protection |
| Password strength checker | Credential policy |
| Encrypt / Decrypt data (Fernet AES) | Data protection / encryption at rest |
| Config scanner (public bucket, open ports, MFA...) | Cloud Security Posture Management (CSPM) |
| Firewall rules with default-deny + traffic tester | Security groups / network security |
| Audit logs | Monitoring & logging (CloudTrail-style) |
| Security headers (CSP, X-Frame-Options...) | Application hardening |

## Quick start
Windows: double-click `run.bat` | Mac/Linux: `./run.sh` — then open http://127.0.0.1:5000

Demo login: **demo / Demo@12345**

## Run locally (manual)
```bash
git clone https://github.com/<your-username>/cloud-security-toolkit.git
cd cloud-security-toolkit/backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
Open **http://127.0.0.1:5000**

## Project structure
```
cloud-security-toolkit/
├── backend/   (app.py, requirements.txt)
├── frontend/  (index.html, style.css, script.js)
├── .gitignore
└── README.md
```

## Notes
This is an educational simulation; it does not connect to a real cloud provider.
For production use HTTPS, a managed secrets store (e.g. AWS KMS / Azure Key Vault) and a real database.
