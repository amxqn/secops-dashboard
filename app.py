"""SecOps Command Center — Unified Cybersecurity Web Dashboard.

Zero external dependencies — uses only the Python standard library.
Integrates Password Auditing, Log Threat Analysis, Port Scanning, and
File Integrity Monitoring into a single local web application.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import secrets
import socket
import string
import webbrowser
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).parent
STATIC_DIR = BASE_DIR / "static"

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "admin", "welcome", "monkey", "dragon", "iloveyou",
    "passw0rd", "qwerty123",
}
PASSPHRASE_WORDS = [
    "anchor", "beacon", "cipher", "delta", "ember", "falcon", "granite",
    "harbor", "island", "jungle", "kernel", "lantern", "matrix", "nebula",
    "orbit", "prism", "quartz", "raven", "shield", "timber", "uplink",
    "vector", "walnut", "xenon", "zephyr", "cobalt", "enigma", "glacier",
]
COMMON_PORTS = {
    21: "FTP (unencrypted)", 22: "SSH", 23: "Telnet (insecure)", 25: "SMTP",
    53: "DNS", 80: "HTTP (unencrypted)", 110: "POP3", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB (high-value target)",
    3306: "MySQL", 3389: "RDP (high-value target)", 5432: "PostgreSQL", 8080: "HTTP-Alt",
}
RISKY_PORTS = {21, 23, 445, 3389}

FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)
ACCEPTED_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SAMPLE_LOG = """Dec 20 08:12:01 server sshd[1024]: Failed password for invalid user admin from 203.0.113.45 port 54120 ssh2
Dec 20 08:12:03 server sshd[1024]: Failed password for invalid user admin from 203.0.113.45 port 54121 ssh2
Dec 20 08:12:05 server sshd[1024]: Failed password for root from 203.0.113.45 port 54122 ssh2
Dec 20 08:12:07 server sshd[1024]: Failed password for root from 203.0.113.45 port 54123 ssh2
Dec 20 08:12:09 server sshd[1024]: Failed password for root from 203.0.113.45 port 54124 ssh2
Dec 20 08:12:15 server sshd[1024]: Accepted password for root from 203.0.113.45 port 54125 ssh2
Dec 20 08:15:01 server sshd[1099]: Failed password for invalid user test from 198.51.100.12 port 40111 ssh2
Dec 20 08:15:04 server sshd[1099]: Failed password for invalid user guest from 198.51.100.12 port 40112 ssh2
Dec 20 08:18:22 server sshd[1120]: Accepted publickey for analyst from 10.0.0.5 port 52001 ssh2"""


def format_duration(seconds: float) -> str:
    if seconds < 1:
        return "instant (< 1 sec)"
    for name, value in [
        ("century", 3600 * 24 * 365 * 100),
        ("year", 3600 * 24 * 365),
        ("day", 3600 * 24),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1),
    ]:
        if seconds >= value:
            amt = seconds / value
            if name == "century" and amt >= 2:
                return f"{amt:,.1f} centuries"
            return f"{amt:,.1f} {name}{'s' if amt >= 2 else ''}"
    return "instant"


def audit_password(password: str) -> dict:
    feedback: list[str] = []
    lower = password.lower()
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        charset += 33
    entropy = round(len(password) * math.log2(max(charset, 1)), 2) if password else 0.0

    score = (3 if len(password) >= 16 else 2 if len(password) >= 12 else 1 if len(password) >= 8 else 0)
    score += sum([
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^a-zA-Z0-9]", password)),
    ])
    if len(password) < 12:
        feedback.append("Use at least 12 characters (16+ recommended).")
    if not re.search(r"[A-Z]", password):
        feedback.append("Add uppercase letters.")
    if not re.search(r"[0-9]", password):
        feedback.append("Add numbers.")
    if not re.search(r"[^a-zA-Z0-9]", password):
        feedback.append("Add special characters (!@#$%).")
    if lower in COMMON_PASSWORDS:
        score = 0
        feedback.append("Commonly breached password — replace immediately.")
    if re.search(r"(.)\1{2,}", password):
        score = max(0, score - 1)
        feedback.append("Avoid repeating the same character 3+ times.")
    if re.search(r"(012|123|234|345|456|567|678|789|abc|qwe|asd)", lower):
        score = max(0, score - 1)
        feedback.append("Avoid predictable sequences (123, abc, qwe).")
    if re.search(r"(19|20)\d{2}", password):
        feedback.append("Avoid using years or dates.")

    score = min(score, 7)
    if score >= 6 and entropy >= 75:
        rating = "Very Strong"
    elif score >= 5 and entropy >= 55:
        rating = "Strong"
    elif score >= 3 and entropy >= 40:
        rating = "Moderate"
    else:
        rating = "Weak"

    crack_seconds = (2 ** entropy) / (2 * 1e10) if entropy > 0 else 0
    return {
        "length": len(password),
        "entropy_bits": entropy,
        "score": score,
        "rating": rating,
        "crack_time": format_duration(crack_seconds),
        "feedback": feedback or ["Excellent password! Store it in a password manager."],
    }


def analyze_logs(text: str, threshold: int = 5) -> dict:
    failed_by_ip: Counter[str] = Counter()
    failed_by_user: Counter[str] = Counter()
    accepted_by_ip: Counter[str] = Counter()
    total_failed = total_accepted = 0
    for line in text.splitlines():
        if m := FAILED_RE.search(line):
            failed_by_ip[m.group("ip")] += 1
            failed_by_user[m.group("user")] += 1
            total_failed += 1
        elif m := ACCEPTED_RE.search(line):
            accepted_by_ip[m.group("ip")] += 1
            total_accepted += 1

    suspicious = [
        {
            "ip": ip,
            "failed_attempts": cnt,
            "successful_logins": accepted_by_ip.get(ip, 0),
            "severity": "HIGH" if accepted_by_ip.get(ip, 0) > 0 else "MEDIUM",
        }
        for ip, cnt in failed_by_ip.most_common()
        if cnt >= threshold
    ]
    return {
        "total_failed": total_failed,
        "total_accepted": total_accepted,
        "unique_ips": len(failed_by_ip),
        "threshold": threshold,
        "suspicious_ips": suspicious,
        "top_users": [{"user": u, "count": c} for u, c in failed_by_user.most_common(8)],
    }


def parse_ports(spec: str) -> list[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = map(int, part.split("-", 1))
            ports.update(range(max(1, a), min(65535, b) + 1))
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)[:200]  # Safety cap


def scan_target(host: str, ports: list[int]) -> list[dict]:
    def probe(port: int) -> dict | None:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.4)
                if s.connect_ex((host, port)) == 0:
                    return {
                        "port": port,
                        "service": COMMON_PORTS.get(port, "Unknown"),
                        "risky": port in RISKY_PORTS,
                    }
        except OSError:
            return None
        return None

    open_ports: list[dict] = []
    with ThreadPoolExecutor(max_workers=40) as ex:
        for res in as_completed(ex.submit(probe, p) for p in ports):
            if r := res.result():
                open_ports.append(r)
    return sorted(open_ports, key=lambda x: x["port"])


def hash_directory(directory: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for fp in sorted(directory.rglob("*")):
        if fp.is_file() and fp.name != "baseline.json":
            h = hashlib.sha256()
            with fp.open("rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            out[fp.relative_to(directory).as_posix()] = h.hexdigest()
    return out


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b"{}"
        return json.loads(body.decode("utf-8"))

    def do_GET(self) -> None:
        if self.path == "/" or self.path == "/index.html":
            html = (STATIC_DIR / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        elif self.path == "/api/sample-log":
            self._send_json({"log": SAMPLE_LOG})
        elif self.path == "/api/generate-password":
            alpha = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
            pwd = "".join(secrets.choice(alpha) for _ in range(18))
            phrase = "-".join(secrets.choice(PASSPHRASE_WORDS) for _ in range(4))
            self._send_json({"password": pwd, "passphrase": phrase})
        else:
            self._send_json({"error": "Not found"}, 404)

    def do_POST(self) -> None:
        try:
            data = self._read_json()
            if self.path == "/api/audit":
                self._send_json(audit_password(str(data.get("password", ""))))
            elif self.path == "/api/analyze-log":
                log_text = str(data.get("log", ""))
                threshold = max(1, int(data.get("threshold", 5)))
                self._send_json(analyze_logs(log_text, threshold))
            elif self.path == "/api/scan":
                target = str(data.get("target", "127.0.0.1")).strip() or "127.0.0.1"
                ports = parse_ports(str(data.get("ports", "21,22,80,135,443,445,3306,3389,8080")))
                self._send_json({"target": target, "open_ports": scan_target(target, ports)})
            elif self.path == "/api/fim":
                action = data.get("action", "check")
                folder = Path(str(data.get("directory", ".")))
                if not folder.exists() or not folder.is_dir():
                    return self._send_json({"error": f"Directory not found: {folder}"}, 400)
                baseline_file = BASE_DIR / ".fim_baseline.json"
                if action == "init":
                    bl = hash_directory(folder)
                    baseline_file.write_text(json.dumps(bl, indent=2), encoding="utf-8")
                    self._send_json({"action": "init", "files_indexed": len(bl)})
                else:
                    if not baseline_file.exists():
                        return self._send_json({"error": "No baseline found. Click Initialize Baseline first."}, 400)
                    old = json.loads(baseline_file.read_text(encoding="utf-8"))
                    cur = hash_directory(folder)
                    self._send_json({
                        "added": sorted(set(cur) - set(old)),
                        "deleted": sorted(set(old) - set(cur)),
                        "modified": sorted(k for k in set(cur) & set(old) if cur[k] != old[k]),
                    })
            else:
                self._send_json({"error": "Not found"}, 404)
        except Exception as exc:
            self._send_json({"error": str(exc)}, 500)


def main() -> None:
    parser = argparse.ArgumentParser(description="Launch the SecOps Command Center web dashboard.")
    parser.add_argument("--port", type=int, default=8000, help="Local port (default: 8000).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser.")
    args = parser.parse_args()

    url = f"http://127.0.0.1:{args.port}"
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DashboardHandler)
    print(f"SecOps Command Center running at {url} (Press Ctrl+C to stop)")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.server_close()


if __name__ == "__main__":
    main()
