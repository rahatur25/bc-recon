# bc-recon
Python CLI recon tool combining threaded port scanning, banner grabbing, and HTTP header auditing behind an allowlist scope check, with JSON/CSV reporting and run logging.
# bc-recon

A Python CLI reconnaissance tool that combines Labs 1–3 into one script behind a strict allowlist scope check[cite: 1].

## Features
- **Scope check:** Validates the target against `allowlist.txt` before sending any packet.
- **Threaded port scan (Lab 1):** Fast TCP connect scan using `ThreadPoolExecutor`.
- **Banner grabber (Lab 2):** Grabs service banners from open ports.
- **HTTP header audit (Lab 3):** Checks ports `80`, `443`, and `8080` for missing security headers and info leaks.
- **Reporting & logging:** Saves results to `report.json` (optional CSV export) and logs every run to `bc-recon.log`.

## Setup
```bash
source .venv/bin/activate
pip install requests bandit
