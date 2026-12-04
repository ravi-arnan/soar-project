# Laporan Security Audit & Evaluasi Project SOAR (2026-12-02)

Dokumen ini mencatat hasil security audit source code, konfigurasi deployment, dan manajemen dependensi pada repositori `soar-project`, termasuk integrasi **Cloudflare Zero Trust Access**, implementasi **TOTP MFA**, **On-Demand Scan Enrichment**, kontrol **Active Response**, serta perbaikan prioritas yang langsung diterapkan.

---

## 1. Ruang Lingkup Audit

1. **Frontend & Auth Layer (`dashboard/`)**: `src/lib/session.ts`, `src/lib/requestGuard.ts`, `src/lib/twoFactor.ts`, `src/proxy.ts`, `next.config.ts`, `package.json`, dan seluruh Route Handler `/api/*` (termasuk `/api/auth/login`, `/api/auth/logout`, `/api/auth/me`, `/api/auth/mfa/*`, `/api/auth/2fa/*`, `/api/session`, `/api/users`, `/api/commands`, `/api/keys`, `/api/enroll`, `/api/hitl`, `/api/triage`, `/api/scan-results`).
2. **Backend Control Plane & Active Response (`scripts/`)**: `fleet-monitor.py`, `alert-log.py`, `soar_mcp_server.py`, `fleet/{security,totp,installers,scan_enrichment,soc_ops,locks}.py`, `quarantine-file`, `block-domain`, dan `firewall-soar.sh`.
3. **Endpoint Agent (`agent-rs/`)**: `src/main.rs` (command polling, quarantine/restore, sinkhole/unsinkhole, canary ransomware, HTTP listener lokal) dan `src/bin/soar-docker-stats.rs`.
4. **Orchestration, Container & CI (`docker-compose.yml`, `deploy/hardened/docker-compose.yml`, `n8n-workflows/`, `.github/workflows/ci.yml`)**.

---

## 2. Temuan Audit & Status Perbaikan

| ID | Severitas | Komponen | Ringkasan Temuan | Status |
| :--- | :---: | :--- | :--- | :---: |
| **SA-01** | High | `dashboard/src/lib/session.ts`, `dashboard/src/app/api/users/route.ts` | `emailRoleCache` (TTL 5 menit) tidak diinvalidasi saat admin mengubah role, menonaktifkan, atau menghapus user di `POST /api/users`. | **Diperbaiki** |
| **SA-02** | High | `dashboard/src/app/api/session/route.ts`, `docker-compose.yml`, `deploy/hardened/docker-compose.yml` | Endpoint legacy `POST /api/session` menerbitkan cookie `admin` (`master_admin`) hanya bermodal `DASHBOARD_LOGIN_TOKEN`, melewati per-user TOTP MFA. | **Diperbaiki** (disabled by default kecuali `ALLOW_LEGACY_TOKEN_LOGIN=true`) |
| **SA-03** | High | `dashboard/src/app/api/auth/mfa/setup/route.ts`, `scripts/fleet-monitor.py` | Aksi mutasi setup MFA (`confirm`, `disable`, `regenerate_recovery`) belum memiliki rate limiter untuk menahan brute-force TOTP 6-digit dari sesi terkompromi. | **Diperbaiki** |
| **SA-04** | High | `docker-compose.yml` | `n8n` menyetel `NODE_TLS_REJECT_UNAUTHORIZED=0` secara global, menonaktifkan verifikasi sertifikat TLS untuk semua koneksi HTTPS keluar (`VirusTotal`, `AI providers`, `Telegram`, `URLScan`). Node Wazuh sudah memiliki `allowUnauthorizedCerts: true` per-node. | **Diperbaiki** |
| **SA-05** | Medium-High | `scripts/fleet-monitor.py` | `POST /api/auth/login` di backend belum mewajibkan `Authorization: Bearer <FLEET_COMMAND_TOKEN>`, dan `_init_default_users` mencetak password bootstrap ke `stdout` (`docker logs`). | **Diperbaiki** |
| **SA-06** | Medium | `dashboard/src/lib/session.ts`, `dashboard/src/app/api/auth/logout/route.ts` | (a) Jalur Cloudflare Access diam-diam melewati MFA jika `DASHBOARD_LOGIN_TOKEN` tidak valid; (b) `cfJwtCache` tidak dibatasi `payload.exp` & cache tidak dibatasi kapasitas; (c) JWKS tidak force-refresh saat `kid` baru muncul; (d) `logout` memanggil `cfJwtCache.clear()` global dari header tak terverifikasi. | **Diperbaiki** (fail-closed MFA, capped `exp` & bounded cache, force-refresh JWKS, logout hanya hapus cache sesi terverifikasi) |
| **SA-07** | Medium | `scripts/fleet/installers.py` | Skrip installer/updater (Linux, macOS, Windows) tetap melanjutkan instalasi jika request checksum SHA-256 ke server gagal/kosong (fail-open). | **Diperbaiki** (fail-closed) |
| **SA-08** | Medium | `deploy/hardened/docker-compose.yml`, `dashboard/package.json` | (a) Hardened compose menulis `DASHBOARD_AUTH_TOKEN` alih-alih `DASHBOARD_LOGIN_TOKEN`; (b) `shadcn` berada di `dependencies` sehingga menambah 17 temuan dependensi CLI ke `npm audit --omit=dev`. | **Diperbaiki** (sisa 3 temuan `npm audit` ada di `next`, `sharp`, `source-map-js`) |
| **SA-09** | Medium | `dashboard/src/lib/session.ts`, `scripts/fleet/users_cf.py` | Cookie lokal `soar_session` (TTL 8 jam) masih bersifat stateless HMAC tanpa `token_version` / revalidasi `active=1` ke SQLite jika akun dihapus setelah login. | **Diperbaiki (2026-12-04)** |
| **SA-10** | Low | `dashboard/src/lib/requestGuard.ts` | `originAllowed()` memakai fallback `x-forwarded-host` / `host` (aman di balik Cloudflare Tunnel, berisiko spoof jika port 3000 dibuka langsung); `clientIpFromCf()` memakai bucket `"local-client"` bersama untuk akses non-Cloudflare. | **Diperbaiki (2026-12-04)** |
| **SA-11** | Low | `scripts/fleet/security.py`, root lokal (`api_key_n8n.txt`) | `encrypt_secret()` jatuh ke plaintext jika `SOAR_SETTINGS_ENCRYPTION_KEY` belum diset; file lokal `api_key_n8n.txt` (gitignored) berizin `0644`. | **Backlog Operasional** |

---

## 3. Rincian Perbaikan yang Diterapkan

1. **Hardening Session, Cache, & Cloudflare Access (`dashboard/src/lib/session.ts`, `dashboard/src/app/api/users/route.ts`, `dashboard/src/app/api/auth/logout/route.ts`)**:
   - Menambahkan `clearAllCachedEmailSessions()` dan membatasi kapasitas `emailRoleCache`, `cfJwtCache`, serta `lastTouchCache` (`MAX_SESSION_CACHE_ENTRIES = 2000`).
   - `POST /api/users` kini menginvalidasi cache role email Cloudflare Access setiap kali aksi `update`, `delete`, atau `reset_mfa` berhasil.
   - `resolveSessionState()` memberlakukan fail-closed MFA untuk user Cloudflare Access yang mengaktifkan TOTP walau `DASHBOARD_LOGIN_TOKEN` tidak valid.
   - `verifyCloudflareAccessJwt()` melakukan force-refresh JWKS sekali jika `kid` belum ditemukan di cache, dan `verifiedCloudflareEmail()` membatasi TTL cache ke `min(now + 5 menit, payload.exp)`.
   - `POST /api/auth/logout` hanya menghapus cache email milik sesi yang terverifikasi lewat `resolveSessionState()`.
2. **Penutupan Bypass Legacy Login & Proteksi Brute-Force MFA Setup (`dashboard/src/app/api/session/route.ts`, `dashboard/src/app/api/auth/mfa/setup/route.ts`, `dashboard/src/app/api/auth/login/route.ts`, `scripts/fleet-monitor.py`)**:
   - `POST /api/session` kini mengembalikan `403` secara default kecuali `ALLOW_LEGACY_TOKEN_LOGIN=true` diaktifkan secara eksplisit.
   - `POST /api/auth/mfa/setup` di Next.js dan `fleet-monitor.py` kini dilindungi rate limiter (`SlidingWindowLimiter` / `_check_login_rate_limit`, maks 10 percobaan gagal per 15 menit) untuk aksi `confirm`, `disable`, dan `regenerate_recovery`.
   - `POST /api/auth/login` di `fleet-monitor.py` kini mewajibkan `Authorization: Bearer <FLEET_COMMAND_TOKEN>`, dan `dashboard/src/app/api/auth/login/route.ts` mengirimkan token tersebut.
   - `_init_default_users()` di `fleet-monitor.py` menulis kredensial bootstrap ke file berizin `0600` (`.bootstrap-admin-credentials`) alih-alih mencetak password ke `stdout`.
3. **Hardening Installer, Compose, & Dependency Produksi (`scripts/fleet/installers.py`, `docker-compose.yml`, `deploy/hardened/docker-compose.yml`, `dashboard/package.json`)**:
   - Seluruh skrip installer dan updater (`linux`, `macos`, `windows`) wajib mendapatkan checksum SHA-256 64-hex yang valid dan gagal-tertutup (fail-closed) jika checksum tidak valid.
   - Menghapus `NODE_TLS_REJECT_UNAUTHORIZED=0` dari `docker-compose.yml`.
   - Mengganti `DASHBOARD_AUTH_TOKEN` menjadi `DASHBOARD_LOGIN_TOKEN` pada `deploy/hardened/docker-compose.yml` serta menyertakan `ALLOW_LEGACY_TOKEN_LOGIN=false` pada `.env.example`, `docker-compose.yml`, dan `deploy/hardened/docker-compose.yml`.
   - Memindahkan `shadcn` dari `dependencies` ke `devDependencies` di `dashboard/package.json` dan memperbarui `dashboard/package-lock.json`.

---

## 4. Kontrol Keamanan yang Terverifikasi Baik

- **Cloudflare Access JWT Verification**: RS256 JWKS verification via `https://<team>/cdn-cgi/access/certs`, validasi `aud`, `exp`, `nbf`, dan penolakan header mentah tanpa JWT ketika `ALLOW_UNVERIFIED_CF_HEADERS` tidak aktif.
- **Endpoint Containment & Active Response**: `agent-rs`, `quarantine-file`, dan `block-domain` menolak symlink, memvalidasi path absolut via canonicalization serta watch-root boundary, memakai manifest-only restore, dan melindungi domain/path infrastruktur kritis dari self-DoS.
- **Injection & XSS Hygiene**: Query SQLite backend menggunakan parameterized query; rendering ikon pada `WuiIcon.tsx` hanya memakai string SVG statis internal tanpa input pengguna; HTTP security headers (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`) terpasang di `next.config.ts`.

---

## 5. Hasil Verifikasi Suite & Audit Dependensi

Seluruh pengujian dijalankan setelah perbaikan diterapkan:

- **Python Backend (`scripts`)**: `python3 -m unittest discover -s scripts` (`242/242 PASS`, termasuk test baru untuk auth bearer `/api/auth/login` dan rate limit `/api/auth/mfa/setup`).
- **Python Deploy (`deploy`)**: `python3 -m unittest discover -s deploy` (`7/7 PASS`).
- **Next.js Dashboard (`dashboard`)**: `npm --prefix dashboard run check` (`36/36` unit test PASS termasuk skenario default-disabled `/api/session`, fail-closed MFA, dan rate limit MFA setup; `eslint` 0 error; `tsc --noEmit` 0 error; `next build` sukses).
- **Rust Endpoint Agent (`agent-rs`)**: `cargo test --manifest-path agent-rs/Cargo.toml` (`21/21` `soar-agent` + `3/3` `soar-docker-stats` PASS).
- **Production Dependency Audit (`npm --prefix dashboard audit --omit=dev`)**: turun dari `20` temuan (8 moderate, 9 high, 3 critical) menjadi `3` temuan pada 2026-12-02, lalu turun menjadi **`1` temuan (`source-map-js` transitif di PostCSS)** pada 2026-12-04 setelah upgrade `next` ke `16.5.0` (menutup temuan `next` dan `sharp`).

---

## 6. Pembaruan Tindak Lanjut (2026-12-04)

1. **Penutupan `SA-09` (`token_version` & Revalidasi Cookie `soar_session`)**:
   - Menambahkan kolom `token_version` pada tabel `users` (`scripts/fleet/users_cf.py` + migrasi `ALTER TABLE` di `scripts/fleet-monitor.py`), menaikkan `token_version` otomatis setiap perubahan `role`, `active`, `password`, maupun `disable`/`reset_mfa`, serta mendukung lookup by `username` di `GET /api/users/lookup`.
   - `resolveSessionState()` di `dashboard/src/lib/session.ts` kini memvalidasi `active=1` dan `token_version` cookie lokal secara fail-closed (cache TTL 30 detik yang langsung diinvalidasi via `clearCachedUserSession` / `clearAllCachedEmailSessions` di `POST /api/users`).
2. **Penutupan `SA-10` (`originAllowed` & `clientIpFromCf`)**:
   - `originAllowed()` di `dashboard/src/lib/requestGuard.ts` tidak lagi jatuh ke header `X-Forwarded-Host` / `Host` yang dapat di-spoof ketika `DASHBOARD_ALLOWED_ORIGINS` dikonfigurasi (serta fail-closed di `NODE_ENV=production` jika allowlist kosong).
   - `clientIpFromCf()` tetap memprioritaskan `cf-connecting-ip` dan mendukung `x-real-ip` / `x-forwarded-for` secara opt-in lewat `TRUST_PROXY_IP_HEADERS=true`.
3. **Modularisasi `scripts/fleet-monitor.py` & Upgrade `next@16.5.0`**:
   - Mengekstrak modul `scripts/fleet/ai_providers.py`, `scripts/fleet/users_cf.py`, dan `scripts/fleet/enrollment.py`, memangkas ukuran `scripts/fleet-monitor.py` dari 6.839 baris menjadi ~5.315 baris tanpa memutus kompatibilitas suite uji.
   - Meng-upgrade `next` dan `eslint-config-next` ke `16.5.0`.

---

## 7. Penilaian Project Keseluruhan

| Aspek Penilaian | Skor | Catatan |
| :--- | :---: | :--- |
| Arsitektur & Desain Sistem | **9.0 / 10** | Pemisahan tanggung jawab jelas antara Rust agent, Python control plane + SQLite durable state, Next.js Zero-Trust UI, `soar-indexer-rs`, n8n, dan MCP server. |
| Keamanan & Zero-Trust Posture | **9.1 / 10** | Naik setelah penutupan `SA-09` (`token_version` + revalidasi `active=1`), `SA-10` (strict `originAllowed`), dan upgrade `next@16.5.0` (0 critical di `npm audit --omit=dev`). |
| Kualitas Kode & Modularitas | **8.4 / 10** | Ekstraksi `ai_providers.py`, `users_cf.py`, dan `enrollment.py` ke `scripts/fleet/` memangkas `fleet-monitor.py` (~5.315 baris); `Handler` tetap dapat dipecah bertahap di siklus berikut. |
| Testing & CI/CD | **9.0 / 10** | Lebih dari 295 automated test across Python, TypeScript, dan Rust lulus, disertai CI Gitleaks dan validasi konfigurasi. |
| Dokumentasi & Operasional | **9.2 / 10** | Dokumentasi ID/EN lengkap, benchmark empiris, laporan insiden nyata, serta skrip backup, firewall, dan systemd timer tersedia. |
| **Skor Total** | **8.9 / 10** | **Production-ready** dengan sisa backlog operasional minor (`SA-11` file `.env` / `SOAR_SETTINGS_ENCRYPTION_KEY` di host). |
