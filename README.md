# 🛡 AI Endpoint Guardian

> **AI-Powered Endpoint Vulnerability Detection & Self-Healing System**

AI Endpoint Guardian is an intelligent endpoint security solution that combines **real-time Windows endpoint inspection**, **AI-powered vulnerability analysis using Groq LLM**, **Human-in-the-Loop approval**, and **controlled live remediation** to detect, analyze, and remediate endpoint security vulnerabilities.

Unlike traditional automation, the AI **never executes arbitrary commands**. Instead, it analyzes the endpoint, recommends trusted remediation actions, and the application securely maps those actions to approved PowerShell commands before execution.

---

# ✨ Features

- 🔍 Real-time Windows Endpoint Security Inspection
- 🤖 AI-powered Vulnerability Analysis using Groq LLM
- ⚠ Dynamic Risk Assessment
- 🛡 Human Approval before Remediation
- ⚙ Controlled Live PowerShell Remediation
- ✔ Automatic Post-Remediation Verification
- 📜 Security Activity Logging
- 🌐 Interactive Flask Web Dashboard
- 🔒 Safe Trusted Action Mapping

---

# 🏗️ System Architecture

```
                Windows Endpoint
                       │
                       ▼
          Endpoint Security Inspection
                       │
                       ▼
             Security Report Generation
                       │
                       ▼
               Groq AI Vulnerability Analysis
                       │
                       ▼
        Trusted Remediation Action Selection
                       │
                       ▼
             Human Approval Required
                       │
                       ▼
          Live PowerShell Remediation
                       │
                       ▼
          Automatic Verification Scan
                       │
                       ▼
              Security Activity Logs
```

---

# 📂 Project Structure

```
AI-Endpoint-Guardian/
│
├── app.py
├── flask_app.py
├── ai_engine.py
├── inspector.py
├── remediation.py
├── config.py
├── logger_util.py
├── verifier.py
├── requirements.txt
│
├── templates/
│   └── index.html
│
├── static/
│   └── style.css
│
├── security.log
└── README.md
```

---

# 🛠️ Technology Stack

### Backend
- Python 3.11+
- Flask

### AI
- Groq API
- Llama 3.3 70B Versatile

### Endpoint Security
- Windows Defender
- Windows Firewall
- PowerShell

### Frontend
- HTML
- CSS
- JavaScript

---

# 🔍 Endpoint Inspection

The inspection module collects the current security posture of the Windows endpoint by checking:

- Windows Firewall Status
- Microsoft Defender Status
- Real-Time Protection
- Network Protection
- PUA Protection
- Cloud Protection
- Defender Signatures
- Quick Scan Status

The inspection phase is **read-only** and does not modify the system.

---

# 🤖 AI Vulnerability Analysis

The collected endpoint report is securely sent to the **Groq Large Language Model**, which evaluates the endpoint and determines:

- Vulnerability Status
- Risk Level
- Root Cause
- Security Impact
- Recommended Remediation Actions

Example AI response:

```json
{
  "risk_level": "High",
  "reason": "Network Protection is disabled.",
  "actions": [
    {
      "action": "ENABLE_NETWORK_PROTECTION",
      "reason": "Network Protection is disabled."
    }
  ]
}
```

---

# 🔒 Trusted Remediation

For security reasons, the AI never generates executable PowerShell commands.

Instead, it returns predefined trusted action identifiers such as:

```
ENABLE_FIREWALL
ENABLE_NETWORK_PROTECTION
UPDATE_DEFENDER_SIGNATURES
```

These identifiers are securely mapped to approved PowerShell commands inside **remediation.py**, ensuring only trusted actions can be executed.

---

# 👤 Human-in-the-Loop Approval

Before any security change is applied, the administrator reviews:

- Detected vulnerabilities
- Risk level
- AI explanation
- Proposed remediation actions

The administrator can either:

- ✅ Approve and execute remediation
- ❌ Reject remediation

No system changes occur without explicit approval.

---

# ⚙️ Live Remediation

When **LIVE_MODE=true**, the application executes trusted PowerShell commands.

Example:

```powershell
Set-MpPreference -EnableNetworkProtection Enabled

Set-NetFirewallProfile -Enabled True

Update-MpSignature
```

Administrator privileges are required.

---

# ✔ Automatic Verification

After remediation, the endpoint is scanned again.

The application compares the endpoint state **before** and **after** remediation to verify that the security changes were successfully applied.

Example:

```
Network Protection

Before : Disabled

After  : Enabled
```

---

# 📜 Activity Logging

Every security event is recorded in `security.log`.

Example:

```
Security workflow started

Endpoint inspection completed

AI vulnerability analysis completed

Human approved remediation

PowerShell remediation executed

Verification completed
```

---

# 🌐 Web Dashboard

The Flask dashboard provides:

- Endpoint Security Scan
- AI Vulnerability Analysis
- Human Approval
- Live Remediation Status
- Verification Results
- Security Logs

---

# ▶️ Running the Project

## 1. Clone the Repository

```bash
git clone https://github.com/yourusername/AI-Endpoint-Guardian.git

cd AI-Endpoint-Guardian
```

---

## 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate the environment:

**Windows**

```bash
.venv\Scripts\activate
```

---

## 3. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 4. Configure Environment Variables

Create a `.env` file.

Example:

```env
GROQ_API_KEY=YOUR_GROQ_API_KEY
GROQ_MODEL=llama-3.3-70b-versatile
LIVE_MODE=true
POWERSHELL_TIMEOUT_SECONDS=60
LOG_FILE=security.log
```

---

## 5. Run the Flask Application

```bash
python flask_app.py
```

Open your browser:

```
http://127.0.0.1:5000
```

---

# 💻 Running the CLI Version

```bash
python app.py
```

Workflow:

```
Endpoint Inspection
        ↓
AI Analysis
        ↓
Review Proposed Actions
        ↓
Human Approval
        ↓
Live Remediation
        ↓
Automatic Verification
```

---

# 🔐 Security Considerations

- Human approval required before remediation
- Trusted action mapping
- No arbitrary AI-generated PowerShell execution
- Administrator privileges required
- Automatic post-remediation verification
- Complete security activity logging

---

# 📊 Workflow Overview

```
Security Scan
      │
      ▼
Endpoint Inspection
      │
      ▼
Groq AI Analysis
      │
      ▼
Trusted Action Selection
      │
      ▼
Human Approval
      │
      ▼
Live Remediation
      │
      ▼
Verification
      │
      ▼
Security Logs
```

---

# 👥 Contributors

| **Ashub Shafqat** & **Maham Iftikhar** | Project Collaboration

---

# 📄 License

This project is developed for **educational, research, and cybersecurity learning purposes**.

---

## ⭐ Acknowledgement

If you find this project useful, consider giving it a ⭐ on GitHub and contributing to its future development.
