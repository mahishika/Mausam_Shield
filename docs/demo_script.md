# MausamShield — 2-Minute Live Video Demo Script

**Goal**: Show that even while an attack is fought inside (*"Andar ladai chale"*), citizens keep getting verified, fresh weather and Bot answers (*"bahar mausam milta rahe"*).

## Start the Stack
```bash
# macOS (VS Code terminal)
bash start.sh
```
Open `http://127.0.0.1:5173`.

## 0:00 – 0:25 | Citizen Portal, Freshness & Help Bot
1. Show the 12-city overview, **Last Updated** (relative age + exact IST time), and **Ed25519 Verified** warnings.
2. Toggle **हिन्दी / English** and **Low-Data: ON** (radar imagery pauses cleanly).
3. Ask the **Verified Help Bot**: `"delhi ka mausam"`, `"last updated"`, `"all warnings"`, and `"stock price of xyz"` (proves it refuses unverified/off-topic questions).

## 0:25 – 0:50 | Local-Only Admin Login & Live Flow Stage
1. Open **Admin & Simulator** tab → click **Get Demo TOTP** → Sign In.
2. Highlight the **LIVE SYNC (2.5s)** indicator, 6/6 healthy services, and the **Live Attack-to-Defense Flow Diagram**.

## 0:50 – 1:25 | Real External Attack (Terminal → Browser Lights Up Live!)
1. Expand **Run a Real External Attack** and copy the **SQL Injection** `curl` command.
2. Run it in a 2nd VS Code terminal → watch the **red live toast**, animated diagram, and **English / हिन्दी** plain-language timeline (*When · What · How*) trigger automatically!
3. Optional: Run the **Real Radar Defacement** command (`echo '<svg><text>HACKED</text></svg>' > runtime/private/radar/radar_india.svg`) and wait ~4s to show automatic SHA-256 detection and self-healing restore from append-only backup.

## 1:25 – 1:50 | Failover & Citizen Continuity Proof
1. Click **Server Compromise** → `api-main` turns red (`ISOLATED 503`), `api-standby` turns green (`ACTIVE NOW`).
2. Click **→ Verify on Citizen View** → show **`BACKUP ACTIVE · 0 DOWNTIME`**, **Last Updated**, and ask the Bot `"service status"` (answered live by `api-standby`).
3. Switch back to **Admin & Simulator** (stays logged in!) → click **Approve & Apply Fix** → traffic switches smoothly back to `api-main`.

## 1:50 – 2:00 | Unknown Threat Honesty & Compliance
1. Click **Unknown Anomaly** → system isolates & restores, marks cause **Unknown — awaiting admin investigation** (never pretends it's fixed).
2. Expand **Hindi Incident Report** and **CERT-In Draft (Never Auto-Sent)**, then open **Service Status** to show sanitized public notices.
