# MausamShield

> **"Andar ladai chale, bahar mausam milta rahe."**

A self-healing public weather and warning service demonstration built with **React, Vite, Tailwind CSS, Flask, SQLite, OWASP ModSecurity CRS Nginx, Docker Compose, Open-Meteo, Telegram Bot API, and optional Gemini free tier**.

## Quick Start (One Command)

### Native Local Mode (Windows PowerShell)
```powershell
.\start.ps1
```
### Native Local Mode (Linux / macOS)
```bash
./start.sh
```
### Docker Compose Mode (with `owasp/modsecurity-crs` Nginx)
```bash
docker compose up --build
```
- **Public UI**: `http://127.0.0.1:5173` (native) or `http://127.0.0.1:8080` (Docker)
- **Public API Gateway**: `http://127.0.0.1:8080/api/weather`
- **Local-Only Admin API**: `http://127.0.0.1:5004`

## Architecture & Documentation
- [Architecture & Network Isolation](docs/architecture.md)
- [2-Minute Demo Script](docs/demo_script.md)
- [Limitations & Untested Threats](docs/limitations.md)

## Running Automated Tests & Security Gate
```powershell
.\.venv\Scripts\python.exe scripts\security_scan.py
.\.venv\Scripts\python.exe -m pytest -v
```
