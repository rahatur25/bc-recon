import argparse
import csv
import datetime
import json
import logging
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

import requests

logging.basicConfig(
    filename="bc-recon.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

REQUIRED_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]
LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version"]


def load_allowlist(filepath="allowlist.txt"):
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            return {
                line.strip()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            }
    except FileNotFoundError:
        print(f"[-] Error: '{filepath}' not found.")
        sys.exit(1)


def parse_ports(port_str):
    ports = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def check_port(host, port, timeout=0.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return port, s.connect_ex((host, port)) == 0
    except OSError:
        return port, False


def scan_ports(host, ports, workers=100):
    ip = socket.gethostbyname(host)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: check_port(ip, p), ports)
    return ip, [p for p, is_open in results if is_open]


def grab_banner(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            if port in (80, 8080):
                req = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n"
                s.sendall(req.encode("utf-8"))
            return s.recv(1024).decode(errors="replace").strip()[:120]
    except OSError as e:
        return f"[-] {type(e).__name__}"


def audit_headers(host, port):
    scheme = "https" if port == 443 else "http"
    url = f"{scheme}://{host}:{port}"
    result = {"url": url, "status_code": None, "missing": [], "leaks": {}}

    try:
        r = requests.get(url, timeout=10)
        result["status_code"] = r.status_code

        for h in REQUIRED_HEADERS:
            if h not in r.headers:
                result["missing"].append(h)

        for h in LEAKY_HEADERS:
            if h in r.headers:
                result["leaks"][h] = r.headers[h]
    except requests.RequestException as e:
        result["error"] = type(e).__name__

    return result


def save_csv(report, csv_path):
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["target", "port", "banner", "missing_headers", "info_leaks"])
        for item in report["open_ports"]:
            port = item["port"]
            audit = report["header_audits"].get(str(port), {})
            writer.writerow([
                report["target"],
                port,
                item["banner"],
                "; ".join(audit.get("missing", [])),
                "; ".join(f"{k}: {v}" for k, v in audit.get("leaks", {}).items()),
            ])


def main():
    parser = argparse.ArgumentParser(
        description="bc-recon.py - Mini Recon Tool (Labs 1-3 combined)"
    )
    parser.add_argument("target", help="Target IP or hostname (must be in allowlist)")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range (e.g. 1-1024 or 22,80,443)")
    parser.add_argument("-o", "--output", default="report.json", help="Output JSON file path")
    parser.add_argument("--csv", help="Optional CSV output file path")
    args = parser.parse_args()

    allowlist = load_allowlist()
    if args.target not in allowlist:
        msg = f"Target '{args.target}' is NOT in allowlist.txt! Scan blocked."
        print(f"[-] {msg}")
        logging.warning(msg)
        sys.exit(1)

    ports = parse_ports(args.ports)
    logging.info("Started scan on %s (ports: %s)", args.target, args.ports)
    print(f"[*] Scanning {args.target} ({len(ports)} ports)...")

    ip, open_ports = scan_ports(args.target, ports)
    print(f"[+] Open ports found on {ip}: {open_ports}")

    report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": args.target,
        "ip": ip,
        "port_range": args.ports,
        "open_ports": [],
        "header_audits": {},
    }

    for port in open_ports:
        banner = grab_banner(ip, port)
        print(f"    {port} -> {banner}")
        report["open_ports"].append({"port": port, "banner": banner})

        if port in (80, 443, 8080):
            print(f"[*] Running HTTP Header Audit on port {port}...")
            audit = audit_headers(args.target, port)
            report["header_audits"][str(port)] = audit
            print(f"    Missing headers: {audit['missing']}")
            if audit["leaks"]:
                print(f"    Info leaks: {audit['leaks']}")

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[+] Report saved to {args.output}")

    if args.csv:
        save_csv(report, args.csv)
        print(f"[+] CSV report saved to {args.csv}")

    logging.info("Finished scan on %s. Open ports: %s", args.target, open_ports)


if __name__ == "__main__":
    main()