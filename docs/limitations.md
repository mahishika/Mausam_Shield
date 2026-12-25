# Limitations & Untested Threats

MausamShield is a self-healing **demonstration** platform. The following threats and operational boundaries are **not** mitigated or tested in this local/containerized setup:

1. **Large-Scale Volumetric DDoS (L3/L4/L7 Floods)**:
   - Local rate limiting (Nginx `limit_req` and Python sliding window) mitigates single-host/small bursts, but cannot survive bandwidth-saturating volumetric DDoS without upstream Anycast/CDN scrubbing (e.g., Cloudflare, Akamai, or NIC DDoS protection).
2. **DNS Hijacking / BGP Route Hijacking**:
   - DNSSEC, RPKI, and registrar-level MFA are outside the application stack.
3. **Host OS / Hypervisor / Kernel Compromise**:
   - If the underlying host kernel or Docker daemon is compromised, container isolation (`cap_drop: ALL`, `read_only: true`, `private_net`) can be bypassed by a privileged host attacker.
4. **Physical / Insider Access to Host Disk**:
   - Local SQLite files, `.env` keys, and append-only backup directories reside on the same host filesystem in local demo mode. In production, append-only backups and evidence must be shipped to WORM object storage (e.g., S3 Object Lock) in a separate account, and keys stored in an HSM/KMS.
5. **Real-World Zero-Day Exploits in Base Images or Runtimes**:
   - While `pip-audit` and `semgrep` block known CVEs and static anti-patterns at deploy time, previously unknown zero-days in Nginx/Python/Linux require timely base-image rebuilds.
6. **Windows Native Semgrep Limitation**:
   - Semgrep's Python wheel does not support native Windows (`sys_platform == 'win32'`). On Windows, `scripts/security_scan.py` enforces a Python AST static security scan and `pip-audit`, while full Semgrep CRS/SAST runs in Linux/WSL/Docker CI.
