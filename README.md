# SecOps Command Center

A unified, zero-dependency **Cybersecurity Operations Web Dashboard** built with Python's standard library (`http.server`) and a sleek dark-mode HTML/CSS/JS interface.

Brings all 4 of my core security tools into one live browser dashboard:
1. **SSH / Auth Log Threat Analyzer** — Paste logs or load a sample attack log to visualize `HIGH`/`MEDIUM` brute-force alerts and attacking IPs.
2. **Password Strength Auditor** — Real-time strength bar, entropy calculation, crack-time estimate, and secure password generator.
3. **Port Scanner** — Scan authorized hosts (default `127.0.0.1`) directly from the UI and highlight risky ports (`FTP`, `Telnet`, `SMB`, `RDP`).
4. **File Integrity Monitor (FIM)** — Initialize a SHA-256 baseline and detect `ADDED`, `MODIFIED`, and `DELETED` files live.

## Quick Start

```bash
python app.py
```

Then open **`http://127.0.0.1:8000`** in your browser!
