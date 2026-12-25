# MausamShield Architecture

> *"Andar ladai chale, bahar mausam milta rahe."*

## Network & Trust Boundaries

```mermaid
flowchart LR
    PublicUser["Public Citizen / Browser"] -->|"HTTPS/HTTP :8080"| Gateway["gateway (owasp/modsecurity-crs Nginx / WAF)"]
    Gateway --> Frontend["frontend (React + Vite, read-only)"]
    Gateway -->|"Primary"| ApiMain["api-main (read-only public DB)"]
    Gateway -->|"Auto-Failover"| ApiStandby["api-standby (read-only public DB)"]

    subgraph PublicNet ["public_net (DMZ)"]
        Gateway
        Frontend
        ApiMain
        ApiStandby
    end

    subgraph PrivateNet ["private_net (Isolated)"]
        DataSvc["data-service (Open-Meteo, signing, one-way copy)"]
        AdminApi["admin-api (127.0.0.1:5004 local-only + TOTP)"]
        Monitor["monitor (file hashes, health, auto-failover, Telegram)"]
        Backup["backup (scheduled + append-only, verified restore)"]
        PrivDB[("mausam_private.db")]
        PubDB[("mausam_public.db (read-only copy)")]
    end

    DataSvc -->|"One-Way Verified Copy"| PubDB
    ApiMain -.->|"RO Mount"| PubDB
    ApiStandby -.->|"RO Mount"| PubDB
    DataSvc --> PrivDB
    Monitor --> PrivDB
    Backup --> PrivDB
    AdminApi -->|"Local Admin Only"| Monitor
    DataSvc -->|"Allowlisted Outbound"| OpenMeteo["api.open-meteo.com"]
    Monitor -->|"Allowlisted Outbound"| Telegram["api.telegram.org"]
```

## Key Design Decisions & Defaults
- **One-Way Public Copy**: `data-service` writes to `mausam_private.db` and `PRIVATE_RADAR_DIR`, verifies HMAC-SHA256 signatures and SHA-256 file hashes, and atomically copies only non-quarantined, verified records to `mausam_public.db` (`:ro` on `api-main` and `api-standby`).
- **Deny-by-Default**: Gateway only proxies `/api/weather`, `/api/warnings`, `/api/radar/`, `/api/status`, `/api/subscribe`, `/api/bot`, and `/health`. Unknown routes return `404`; honeypot paths (`/admin-login`, `/.env`, `/wp-login.php`, `/phpmyadmin`) trigger temporary IP bans.
- **Outbound Allowlist**: Only `api.open-meteo.com`, `api.telegram.org`, and `generativelanguage.googleapis.com` are permitted externally.
- **Local-Only Admin**: `admin-api` binds strictly to `127.0.0.1:5004`, requires PBKDF2-SHA256 password + RFC 6238 TOTP + CSRF token, and disables the demo simulator whenever `MAUSAM_ENV != local`.
