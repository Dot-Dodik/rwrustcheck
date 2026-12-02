# PRODUCT REQUIREMENTS DOCUMENT (PRD)
## RustMon — Lightweight Checkmk-Parity Multi-Branch Monitoring Platform

- **Versi Dokumen:** 1.0
- **Status:** Ready for Implementation (Google Antigravity Spec)
- **Target Runtime:** Single Docker Container (< 50 MB image, < 150 MB RAM) di OpenMediaVault (OMV) Intel Core i3 Gen 7 (2C/4T, 8 GB RAM)
- **Referensi Pendamping:** `docs/ARCHITECTURE.md`, `docs/PUSH_PROTOCOL.md`

---

## 1. Visi Produk & Tujuan Utama

Membangun platform monitoring infrastruktur mandiri berbasis **100% Rust (Backend/Core)** dan **Web UI modern** yang mereplikasi pengalaman operasional, tampilan, dan kekuatan konsep **Checkmk Raw/Enterprise**—tanpa beban warisan Nagios, Apache/WSGI, Python *cold-start*, maupun ribuan plugin bawaan yang tidak terpakai.

### Sasaran Utama
1. **Checkmk-Parity UX:** Tampilan dan alur kerja (Tactical Overview, Folder Inheritance, Host/Service Views, Perf-O-Meter, Rule Engine, Activate Changes, Acknowledge, Scheduled Downtime, Parent-Child Suppression) dibuat semirip mungkin dengan Checkmk 2.x.
2. **Arsitektur Hybrid Multi-Cabang (Mode 2 Primary + Mode 1 Failover):** Mengoptimalkan **Custom Rust Push Agent** (Android, Linux, Windows) serta polling jaringan cabang yang otomatis berpindah dari Satellite Proxy (Mode 2) ke Direct VPN Polling (Mode 1) saat proxy cabang mati.
3. **Cakupan Perangkat Jaringan Lengkap:** Memantau MikroTik, Ruijie seri EG, Switch Managed & PoE Ruijie, AP Ruijie RAP2250E, AP UniFi U7 Outdoor, Printer Jaringan, dan link WAN antar cabang/depo.
4. **Notifikasi Multi-Kanal & Multi-Peran:** Pengiriman alert otomatis dan tereskalasi melalui **Telegram Bot**, **WhatsApp Bot**, dan **Email (SMTP)** ke kelompok penerima berbeda (`SysAdmin`, `Admin Cabang`, `NOC/Operator`, `User/Manajemen`).

---

## 2. Arsitektur Polling Hybrid (Prioritas Mode 2, Cadangan Mode 1)

Setiap Cabang/Depo (`branch_id`) memiliki konfigurasi `polling_strategy` dengan opsi:
- `HYBRID_PROXY_FIRST` *(Default — Prioritas Mode 2, Cadangan Mode 1)*
- `PROXY_ONLY` *(Khusus Mode 2 untuk cabang tanpa VPN)*
- `DIRECT_ONLY` *(Khusus Mode 1 untuk perangkat di jaringan pusat/VPN langsung)*

### 2.1 Aturan State Machine Failover Cabang
Setiap cabang pada mode `HYBRID_PROXY_FIRST` melacak status proxy-nya secara independen:

| State Cabang | Kondisi Aktif | Perilaku Server Pusat (OMV) |
| :--- | :--- | :--- |
| **`ACTIVE_PROXY` (Mode 2)** | Heartbeat/batch terakhir dari Satellite Proxy `<= proxy_ttl_sec` (default 90s). | Menerima data dari `POST /api/v1/push/batch`. Scheduler SNMP/ICMP pusat untuk cabang ini **PAUSED**. |
| **`FALLBACK_DIRECT` (Mode 1)** | Tidak ada heartbeat proxy `> proxy_ttl_sec` DAN `vpn_fallback_enabled == true`. | 1. Tandai host proxy `CRIT (Proxy Down)` & kirim alert ke SysAdmin.<br>2. Aktifkan `poller-snmp` & `poller-net` pusat untuk polling langsung perangkat cabang via VPN.<br>3. Tandai badge UI cabang sebagai `FALLBACK (VPN)`. |
| **`RECOVERY_STABILIZING`** | Proxy mengirim batch baru saat cabang berada di `FALLBACK_DIRECT`. | Terima data proxy, tunggu **2 siklus batch berturut-turut** (`recovery_confirm_count = 2`) sebelum mematikan `poller` pusat agar mencegah *flapping*. |

### 2.2 Aturan Resolusi Konflik & Offline Buffer
- Setiap `CheckResult` menyertakan metadata `source` (`AgentPush`, `SatelliteProxy`, `CentralFallback`) dan `timestamp_utc`.
- Jika `SatelliteProxy` mengirim *historical buffered data* (data saat internet cabang sempat putus):
  - Data tetap dimasukkan ke penyimpanan time-series (`metrics_raw`) agar grafik tidak bolong.
  - **Live State** dan **Alerting** hanya dievaluasi dari data yang lebih baru dari `last_state_update_utc` (mencegah alert palsu dari kejadian masa lalu).

---

## 3. Matriks Target Monitoring & Protokol

### 3.1 Host Berbasis Custom Rust Push Agent (Android, Linux, Windows)
- Menggunakan protokol pada `docs/PUSH_PROTOCOL.md` (`POST /api/v1/push/agent`).
- Daftar service sepenuhnya ditentukan oleh payload agen (tidak memerlukan plugin discovery Checkmk).
- Mendukung konfigurasi `ttl_sec` per host/folder (misal `180s` untuk Linux/Windows, `600s` untuk Android guna mengantisipasi Doze Mode).
- Auto-registration opsional berbasis *Enrollment Token* per cabang agar penambahan host baru masuk ke folder cabang yang tepat (berstatus *Pending Approval* atau *Auto-Accept* sesuai kebijakan).

### 3.2 Perangkat Jaringan & Printer (Tanpa Plugin Bawaan Checkmk)
Semua pembacaan SNMP dijalankan oleh `poller-snmp` (baik di Server Pusat maupun di Satellite Proxy) menggunakan **Template OID YAML** yang dapat diedit tanpa kompilasi ulang:

| Perangkat | Protokol | MIB / Endpoint Wajib | Metrik & Service Minimum |
| :--- | :--- | :--- | :--- |
| **MikroTik** | SNMPv2c/v3 (+ opsional REST API v7) | `IF-MIB` (64-bit `ifHCInOctets`/`Out`), `MIKROTIK-MIB` | Status interface up/down, bandwidth In/Out (bps), error/discard, CPU, RAM, suhu, tegangan, uptime, status tunnel/VPN. |
| **Ruijie Seri EG & Switch Managed** | SNMPv2c/v3 | `IF-MIB` (64-bit), `RUIJIE-MIB` (`.1.3.6.1.4.1.4881`) | Status port, kecepatan link, trafik uplink antar cabang, error/CRC, CPU, memori, suhu chassis. |
| **Switch PoE Ruijie** | SNMPv2c/v3 | `POWER-ETHERNET-MIB` (RFC 3621), `RUIJIE-MIB` | Total daya PoE terpakai vs budget (Watt & %), status daya per port, deteksi *overload/fault*. |
| **AP Ruijie RAP2250E** | SNMPv2c + ICMP/TCP | `IF-MIB`, `RUIJIE-MIB` (sesuai OID tersedia) | Reachability (ICMP RTT & loss), uptime, trafik radio/uplink, status port PoE induknya di Switch. |
| **AP UniFi U7 Outdoor** | **UniFi Network Controller REST API** + ICMP | Endpoint `/api/s/{site}/stat/device` | Status adopsi/online, jumlah client per radio (2.4/5/6 GHz), channel utilization, trafik TX/RX, uptime, suhu/CPU. |
| **Printer Jaringan** | SNMPv2c | `Printer-MIB` (RFC 3805), `HOST-RESOURCES-MIB` | Status printer (Idle/Printing/Offline/Paper Jam/Door Open), level toner/tinta per warna (%), total *page counter*. |
| **Link WAN Cabang & Depo** | Async ICMP & TCP/HTTP | Raw/unprivileged ping + TCP connect | RTT min/avg/max (ms), *packet loss* (%), *jitter*, ketersediaan layanan HTTP/TCP kritis. |

---

## 4. Fitur Inti Checkmk-Parity (Engine & Web UI)

Antarmuka web dan alur administrasi wajib meniru ergonomi Checkmk 2.x agar pengguna yang sudah terbiasa dengan Checkmk langsung merasa familier.

### 4.1 Navigasi & Tata Letak (Checkmk 2.x Aesthetic)
- **Tema Default:** Dark Mode (skema warna gelap Checkmk dengan aksen hijau `#13d389`, kuning `#ffd703`, merah `#ff3232`, oranye `#ff8800`, abu-abu slate) + opsi Light Mode.
- **Sidebar Kiri (Collapsible):**
  - **Quick Search Bar:** Pencarian instan Host, Service, IP, Cabang, atau Tag dengan shortcut keyboard (`/` atau `Ctrl+K`).
  - **Monitor:** Main Dashboard, Tactical Overview, All Hosts, Host Problems (Unhandled), Service Problems (Unhandled), Branch Map/Matrix, Event History, Downtimes, Proxy Failover Status.
  - **Setup (Pengganti WATO):** Hosts & Folders, Branch & Proxy Config, SNMP Templates (YAML Editor), Monitoring Rules (Thresholds & Intervals), Notification Rules, Timeperiods, Users/Roles/Contact Groups, Agent Tokens, Audit Log.
  - **Tactical Overview Snap-in:** Ringkasan permanen di sidebar/header menampilkan angka *Hosts (Total / Problems / Unhandled / Stale)* dan *Services (Total / Problems / Unhandled / Stale)*.

### 4.2 Struktur Folder & Attribute Inheritance (Gaya WATO)
- Host diorganisasi dalam pohon folder hierarkis, contoh:
  - `Main / Cabang_Surabaya / Network`
  - `Main / Cabang_Surabaya / Kasir_Windows`
  - `Main / Depo_Malang / Android_Devices`
- **Pewarisan Atribut (Inheritance):** Atribut yang dipasang di folder induk (`branch_id`, `parent_host_id`, `snmp_credentials`, `polling_strategy`, `contact_groups`, `check_interval`) otomatis diwarisi seluruh sub-folder dan host di dalamnya, namun tetap bisa di-*override* pada level host tertentu.
- **Host Tags & Labels:** Mendukung pasangan `key:value` (contoh: `tier:critical`, `vendor:ruijie`, `os:android`) sebagai target pencocokan *Rule Engine*.

### 4.3 Alur "Activate Changes" (Staging & Atomic Reload)
- Setiap perubahan di menu **Setup** (tambah host, ubah threshold, edit template SNMP, ubah rule notifikasi) masuk ke antrean *Pending Changes* (ditampilkan sebagai badge kuning di pojok kanan atas: `3 changes`).
- Admin dapat meninjau *Diff / Changelog* sebelum menekan tombol **Activate Changes**.
- Saat ditekan, konfigurasi divalidasi lalu diterapkan secara *atomic hot-reload* ke `state-engine`, `poller-snmp`, `poller-net`, dan `notifier` **tanpa restart container dan tanpa memutus koneksi Push Agent**.

### 4.4 Host & Service Views (Dense Operational Table)
- Kolom standar Checkmk: `State Pill` | `Host` | `Service` | `Icons (Graph, Ack, Downtime, Mode Badge)` | `Status Detail (Summary)` | `Perf-O-Meter` | `Checked` | `Age`.
- **Perf-O-Meter:** Grafik batang mini inline (persentase CPU, Disk, Toner, PoE Budget, atau skala logaritmik Bandwidth/RTT) langsung di dalam baris tabel.
- **Aksi Operasional Interaktif:**
  - **Acknowledge Problem:** Menandai masalah sedang ditangani (dengan komentar & nama admin) sehingga menghentikan eskalasi notifikasi dan menyembunyikannya dari daftar *Unhandled Problems*.
  - **Scheduled Downtime:** Menjadwalkan pemeliharaan (misal 2 jam, atau berulang tiap Minggu 02:00) untuk 1 service, 1 host, atau seluruh 1 cabang (folder). Metrik tetap direkam, alert ditahan.
  - **Force Check Now:** Memicu polling langsung untuk host SNMP/ICMP/UniFi (atau menandai permintaan refresh pada mode proxy).
- **Grafik Historis:** Grafik interaktif per metrik (rentang 1 jam, 4 jam, 24 jam, 7 hari, 30 hari, 180 hari) lengkap dengan garis batas `WARN` (kuning putus-putus) dan `CRIT` (merah putus-putus), serta nilai *Min / Max / Avg / Last*.

### 4.5 State Machine & Parent-Child Topology
- **States:** Host (`UP`, `DOWN`, `UNREACH`, `PEND`), Service (`OK`, `WARN`, `CRIT`, `UNKN`, `PEND`).
- **Soft vs Hard State:** Transisi ke non-OK masuk `SOFT` hingga `max_check_attempts` (default 3) terpenuhi, lalu berubah ke `HARD` dan memicu pipeline notifikasi. Pemulihan ke `OK` langsung `HARD` dan mengirim `RECOVERY`.
- **Parent-Child Suppression:** Jika router cabang (`parent_host_id`) berstatus `DOWN (HARD)`, seluruh perangkat anak di belakangnya (Switch, AP, Printer, PC Kasir) otomatis berstatus `UNREACH` dan notifikasinya **disupresi** agar tidak terjadi badai alert.
- **Flapping Detection:** Jika status berubah `>= 4` kali dalam 20 menit, aktifkan flag `FLAPPING` dan tahan notifikasi sementara sampai stabil.

---

## 5. Sistem Notifikasi Multi-Kanal & RBAC (User, Admin, SysAdmin)

### 5.1 Role-Based Access Control (RBAC) Web UI
| Role | Hak Akses Web UI | Cakupan Data |
| :--- | :--- | :--- |
| **`SuperAdmin`** | Penuh (Setup, Activate Changes, User/RBAC, Token, System Config) | Semua Cabang & Pusat |
| **`SysAdmin`** | Monitor + Setup (Host, SNMP Template, Rules, Notification, Ack, Downtime) | Semua Cabang & Pusat |
| **`BranchAdmin`** | Monitor + Ack + Downtime + Edit Host di cabangnya saja | Hanya Folder/Cabang yang ditugaskan |
| **`Operator / NOC`** | Monitor + Ack + Downtime (Read-only pada menu Setup) | Semua Cabang / sesuai scope |
| **`User` (Manajemen/Staf)** | Dashboard Ringkas & View Read-Only (tanpa akses Setup/Token) | Hanya Host/Folder sesuai *Contact Group* |

### 5.2 Manajemen Kontak & Contact Groups
- Setiap entitas penerima (User/Admin/SysAdmin/Staf) memiliki profil kontak berisi:
  - `email` (untuk SMTP)
  - `telegram_chat_id` (ID pribadi atau grup Telegram cabang)
  - `whatsapp_target` (Nomor WA `628xxx` atau Group ID WA sesuai gateway)
  - `personal_timeperiod` (misal jam kerja saja untuk User biasa, 24x7 untuk SysAdmin)
  - `enabled_channels` (toggle per kanal per user)
- Penerima dikelompokkan ke **Contact Groups**, contoh:
  - `cg-sysadmin-core` (Menerima semua masalah infrastruktur pusat, WAN, Proxy Failover, Router)
  - `cg-admin-surabaya` (Menerima masalah Switch, AP, Printer, dan PC khusus Cabang Surabaya)
  - `cg-user-printer` (Menerima notifikasi `Toner Low / Paper Jam` ke staf admin/user terkait)
  - `cg-management` (Menerima hanya eskalasi outage cabang > 15 menit dan ringkasan harian)

### 5.3 Kanal Notifikasi (Pluggable Providers di `crates/notifier`)
1. **Bot Telegram (`telegram`):**
   - Mengirim via Telegram Bot API (`sendMessage`) dengan format HTML/Markdown rapi: ikon status (`🔴 CRIT`, `🟡 WARN`, `🟢 RECOVERY`, `🟠 PROXY FAILOVER`), Nama Cabang, Host, Service, Output, Metrik, Durasi, dan tombol/link langsung ke halaman detail di Web UI.
   - Mendukung beberapa bot token atau satu bot terpusat yang mengirim ke berbagai `chat_id` (private chat & supergroup dengan dukungan `message_thread_id` / Topic!).
2. **Bot WhatsApp (`whatsapp`):**
   - Arsitektur *adapter* berbasis HTTP Webhook JSON yang dapat dikonfigurasi dari UI (tidak terikat satu vendor), dengan preset siap pakai untuk:
     - **Self-hosted:** WAHA (WhatsApp HTTP API), Evolution API, atau Go-WhatsApp-Web-Multidevice.
     - **Cloud/Gateway:** Fonnte, Wablas, atau Meta WhatsApp Cloud API.
   - Mendukung konfigurasi `endpoint_url`, `auth_header`, `custom_payload_template` (substitusi variabel `{{target}}`, `{{message}}`), dan *rate-limit* jeda antar pesan (misal 1 pesan per 2 detik) agar nomor bot WhatsApp aman dari blokir.
3. **Email (`smtp`):**
   - Menggunakan library Rust `lettre` (STARTTLS / TLS / Auth).
   - Template **HTML Email bergaya Checkmk** (header berwarna sesuai status, tabel metadata Host/Service/Cabang/Waktu, ringkasan metrik) plus *plain-text fallback*.

### 5.4 Rule Engine Notifikasi, Eskalasi & Anti-Spam
- **Aturan Berurutan (Rule-Based):** Mirip Checkmk Notification Rules. Setiap rule memiliki kondisi pencocokan:
  - Folder / `branch_id`
  - Host Tag / Regex Nama Host & Service
  - Jenis Event (`Host DOWN/UP`, `Service OK->WARN`, `WARN->CRIT`, `CRIT->OK`, `Proxy Failover/Recovery`, `Flapping`, `Acknowledge`)
  - `Timeperiod` (contoh: `24x7`, `jam_kerja_senin_sabtu`, `malam_hari`)
- **Bulk / Grouping Notification (Opsional):** Menggabungkan beberapa alert dalam jendela 10–30 detik menjadi 1 pesan ringkas jika terjadi lonjakan event serentak (sangat berguna untuk WhatsApp & Email).
- **Eskalasi Bertingkat:** Contoh:
  - Menit ke-0 (`HARD CRIT`): Kirim ke `cg-admin-cabang` via Telegram.
  - Menit ke-15 (jika belum di-*Acknowledge*): Eskalasi ke `cg-sysadmin-core` via Telegram + WhatsApp.
  - Menit ke-30 (jika Router Cabang masih `DOWN`): Eskalasi ke `cg-management` via WhatsApp + Email.
- **Persistent Notification Spooler (SQLite):** Setiap alert yang gagal terkirim (misal internet pusat sempat terputus atau API Telegram/WA timeout) masuk ke antrean *retry* persisten dengan *exponential backoff* (10s, 30s, 2m, 5m) dan tercatat lengkap di menu **Notification Log**.

---

## 6. Kebutuhan Non-Fungsional (NFR) & Batasan Resource OMV

| Metrik | Target Wajib | Mekanisme Teknis |
| :--- | :--- | :--- |
| **Konsumsi RAM** | `< 150 MB` RSS untuk 500 host & 5.000 service | Zero `fork()`, bounded Tokio channels (`mpsc`), SQLite WAL cache dibatasi (`-16000` KB = 16 MB). |
| **Penggunaan CPU** | `< 10%` rata-rata di i3 Gen 7 (4 thread) | Async I/O penuh, concurrency limiter (`Semaphore`) pada SNMP/ICMP poller. |
| **Disk I/O (OMV)** | Minimal IOPS, ramah HDD & SSD | Batch write metrik tiap 5 detik dalam 1 transaksi SQLite; auto-compaction `metrics_raw` (7 hari) → `metrics_hourly` (180 hari). |
| **Ukuran Docker Image** | `< 50 MB` | Multi-stage build Rust (`musl` / Alpine atau Distroless), frontend statis di-embed ke dalam binary (`rust-embed`). |
| **Keamanan** | Wajib produksi | Password hash Argon2id, sesi JWT/HttpOnly Cookie, enkripsi *at-rest* (AES-256-GCM) untuk kredensial SNMPv3, SMTP password, API Token Telegram/WA, dan UniFi password di SQLite. |
| **Reliabilitas** | Graceful Shutdown | Menangkap `SIGTERM`/`SIGINT`, melakukan flush seluruh buffer metrik & spooler notifikasi ke SQLite sebelum proses berhenti. |

---

## 7. Stack Teknis & Struktur Workspace

### Backend (Rust Workspace — Edition 2024)
- **Runtime:** `tokio` (multi-threaded), `dashmap` (live state in-memory)
- **Web & API:** `axum`, `tower-http`, `rust-embed`
- **Database:** `sqlx` + SQLite (`journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`)
- **Networking & Polling:** `reqwest` (rustls-tls), async SNMPv2c/v3 crate, async ICMP (`surge-ping` / raw socket fallback)
- **Notifikasi:** `lettre` (SMTP async), `reqwest` (Telegram Bot API & WhatsApp Webhook)
- **Keamanan:** `argon2`, `aes-gcm`, `jsonwebtoken`

### Frontend (Web UI Statis Ter-embed)
- **Framework:** SvelteKit (static adapter) atau React + Vite + TypeScript + Tailwind CSS (pilih yang menghasilkan bundle terkecil dan performa tabel padat terbaik).
- **Grafik:** `uPlot` atau `ECharts` (ringan untuk render puluhan grafik time-series).
- **Live Updates:** SSE (*Server-Sent Events*) `/api/v1/events/stream` untuk pembaruan real-time Tactical Overview dan status tabel tanpa polling berat.

### Binary Output
1. `rustmon-server`: Server utama (Docker di OMV).
2. `rustmon-proxy`: Binary ringan (< 10 MB) untuk mini-PC/Linux cabang (Mode 2 Satellite Proxy dengan local SQLite/ring buffer untuk offline resilience). Dapat juga dikompilasi sebagai modul tambahan di agen Rust Linux/Windows yang sudah ada.

---

## 8. Peta Jalan Milestone & Kriteria Penerimaan (Acceptance Criteria)

Setiap milestone harus diselesaikan, diuji, dan diverifikasi tuntas sebelum lanjut ke milestone berikutnya:

- **Milestone 1 — Fondasi Core, Storage & Push Ingest:**
  - `shared-proto`, `storage` (SQLite WAL + batch writer + migrasi), `state-engine` (Soft/Hard, Stale TTL, Parent-Child, Flapping), `ingest-push` (`/api/v1/push/agent` & `/api/v1/push/batch`).
  - *Acceptance:* Agen Rust Push existing dapat mengirim data nyata, status & metrik tersimpan stabil, test parent-child suppression & stale detection lulus 100%.
- **Milestone 2 — Hybrid Failover Engine, SNMP YAML, ICMP & UniFi:**
  - Implementasi Hybrid State Machine (`ACTIVE_PROXY` ↔ `FALLBACK_DIRECT` + histeresis).
  - `poller-snmp` dengan 5 template YAML siap pakai (MikroTik, Ruijie EG, Ruijie Switch PoE, AP RAP2250E, Printer).
  - `poller-net` (Async ICMP, TCP/HTTP, UniFi Controller REST API untuk U7 Outdoor).
  - *Acceptance:* Simulasi mematikan proxy cabang memicu auto-failover ke Mode 1 dalam <= 95 detik dan otomatis kembali ke Mode 2 setelah 2 siklus sehat.
- **Milestone 3 — Multi-Channel Notifier & RBAC:**
  - `notifier` dengan provider Telegram, WhatsApp Webhook Adapter, dan SMTP HTML.
  - Rule engine notifikasi, Timeperiods, Contact Groups, Escalation timer, dan SQLite retry spooler.
  - Sistem autentikasi RBAC (SuperAdmin, SysAdmin, BranchAdmin, Operator, User) + enkripsi kredensial di DB.
  - *Acceptance:* Simulasi `CRIT` mengirim pesan ke Telegram/WA/Email sesuai Contact Group dan Timeperiod; simulasi unacknowledged 15 menit memicu eskalasi.
- **Milestone 4 — Checkmk-Parity Web UI & Staging Workflow:**
  - Sidebar navigasi Checkmk, Quick Search, Tactical Overview real-time (SSE), Dense Host/Service Views dengan Perf-O-Meter, Grafik Historis, Ack/Downtime modal.
  - Menu Setup lengkap (Folder Hierarchy + Inheritance, SNMP Template Editor, Notification Rules, Pending Changes + Atomic Activate Changes).
  - *Acceptance:* Seluruh operasional harian dan konfigurasi cabang bisa dilakukan 100% dari Web UI tanpa menyentuh database manual.
- **Milestone 5 — Satellite Proxy Binary, Packaging Docker & Stress Test:**
  - Build `rustmon-proxy` dengan offline buffer lokal.
  - Multi-stage `Dockerfile` & `docker-compose.yml` untuk OMV.
  - *Acceptance:* Simulasi beban 500 host + 5.000 service selama 1 jam menunjukkan RAM container `< 150 MB`, image `< 50 MB`, dan nol panic.

---

## 9. Aturan Kontrak Kerja untuk Google Antigravity & Coding Skills

Aturan berikut bersifat mengikat sebagai *architectural guardrails* dan melengkapi aturan skill coding lokal yang aktif di workspace Antigravity Anda:

1. **Source of Truth:** Sebelum memulai tugas apa pun, baca `docs/PRD.md`, `docs/ARCHITECTURE.md`, dan `docs/PUSH_PROTOCOL.md`. Jangan mengarang ulang skema payload atau relasi antar crate di luar dokumen kontrak.
2. **Isolasi Konteks per Milestone & Crate:** Kerjakan satu milestone (atau sub-modul crate) per siklus. Jangan memodifikasi crate di luar cakupan tugas kecuali perubahan tipe data eksplisit di `shared-proto`.
3. **Zero Panic di Kode Produksi:** Dilarang menggunakan `.unwrap()`, `.expect()`, atau `panic!()` pada kode non-test. Gunakan `thiserror` di library crate dan `anyhow` di binary crate.
4. **Strict Non-Blocking Async:** Dilarang menjalankan operasi blocking I/O atau komputasi berat tanpa `spawn_blocking` di thread runtime Tokio. Seluruh channel antar komponen wajib `bounded`.
5. **Keamanan Kredensial:** Token bot Telegram, API key WhatsApp, password SMTP, SNMP community/v3 secret, dan kredensial UniFi **wajib dienkripsi** sebelum disimpan ke SQLite dan **tidak pernah** dicetak ke log (`tracing`) maupun dikembalikan dalam plaintext pada response API list.
6. **Definition of Done (DoD) per Tugas:**
   - `cargo check --workspace` lulus tanpa error.
   - `cargo clippy --workspace -- -D warnings` bersih tanpa warning.
   - `cargo test -p <crate_terkait>` lulus termasuk unit test skenario edge-case (failover, suppression, eskalasi notifikasi, enkripsi).
   - Perubahan skema database wajib berupa file migrasi SQL baru yang idempoten (tidak mengedit migrasi lama yang sudah terpasang).
