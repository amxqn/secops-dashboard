# SecOps Center

![SecOps Center Dashboard](screenshot.png)

A dark-mode web dashboard that combines four cybersecurity tools into one interface:

1. **Log Analyzer** — Paste SSH/auth logs to detect brute-force attempts, flag suspicious IPs, and export JSON reports.
2. **Password Auditor** — Check password entropy, weak patterns, and crack time estimates, or generate strong passwords and passphrases.
3. **Port Scanner** — Scan authorized hosts and highlight commonly exposed services (`FTP`, `Telnet`, `SMB`, `RDP`).
4. **File Integrity Monitor** — Create a SHA-256 baseline for a folder and check for added, modified, or deleted files.

## Running

```bash
python app.py
```

Open `http://127.0.0.1:8000` in your browser.
