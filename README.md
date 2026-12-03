# RustMon (`rwrustcheck`)

Server monitoring infrastruktur dan jaringan berbasis **Rust** yang ringan, dirancang dengan arsitektur *Modular Monolith* serta kompatibel dengan ekosistem agent Checkmk (`cmkagent-rust`), perangkat jaringan SNMP, UniFi Controller, dan satellite proxy cabang.

Seluruh antarmuka Web UI dikompilasi dan di-embed langsung ke dalam biner `rustmon-server` sehingga dapat berjalan dalam satu container Alpine minimalis tanpa ketergantungan database eksternal maupun runtime Node.js saat produksi.

---

## Fitur Utama

- **Ringan & Cepat (Single Binary + SQLite WAL):** Menggunakan SQLite mode WAL (*Write-Ahead Logging*) dengan batch writer asinkron dan pemadatan metrik per jam (*hourly compaction*).
- **Multi-Mode Monitoring:** Mendukung pull agent Checkmk TCP `6556` (plain TCP maupun **mTLS Checkmk 2.x** + `HW/SW Inventory`), push agent HTTP, SNMPv2c/v3, ICMP ping asinkron, UniFi Controller API, dan Satellite Proxy cabang.
- **Web UI Tersemat (Checkmk-Style):** Tactical overview, status host/service & `Memory` real-time via SSE (`/api/v1/events/stream`), tampilan **HW/SW Inventory** (System, BIOS, OS, CPU, RAM, Disks, GPU, Software Packages), WATO-style folder & branch hierarchy, editor template SNMP YAML, audit log, dan *Activate Changes* atomik.
- **Notifikasi & Eskalasi:** Mendukung Telegram Bot (termasuk Topic/`message_thread_id`), WhatsApp Webhook, dan Email SMTP dengan timeperiod, rule matcher, bulk grouping, serta retry spooler persisten di SQLite.
- **Keamanan Siap Produksi:** Hash password Argon2id, sesi JWT HttpOnly Cookie, enkripsi *at-rest* AES-256-GCM untuk kredensial sensitif, Bearer token push disimpan sebagai digest SHA-256, serta RBAC 5 role (`SuperAdmin`, `Admin`, `BranchAdmin`, `Operator`, `User`).

---

## Arsitektur & Cara Kerja

Workspace ini menghasilkan dua binary utama:

1. **`rustmon-server`** — Server pusat (biasanya di-deploy lewat Docker di server/NAS seperti OpenMediaVault) yang mencakup:
   - `central_poller`: Penjadwal polling langsung (`cmk_agent_pull`, `snmp_device`, `unifi_ap`, `icmp_only`).
   - `ingest-push`: Endpoint HTTP penerima data push (`POST /api/v1/push/agent` & `POST /api/v1/push/batch`).
   - `state-engine`: Evaluasi status *Soft/Hard*, deteksi *flapping*, pengecekan TTL *stale*, supresi *parent-child*, dan mesin failover cabang.
   - `storage`, `notifier`, dan `web-api` (+ UI statis tersemat).
2. **`rustmon-proxy`** — Satellite proxy ringan di jaringan LAN cabang untuk melakukan polling lokal lalu mengirim batch terkompresi gzip ke `rustmon-server`, lengkap dengan *offline FIFO ring buffer* hingga 500 batch saat koneksi WAN putus.

### Mode Monitoring yang Didukung

| Mode (`host_type`) | Mekanisme Kerja | Kegunaan Utama |
| :--- | :--- | :--- |
| **`cmk_agent_pull`** *(Default)* | Server menarik data langsung ke port **TCP `6556`** (plain TCP atau **Checkmk 2.x mTLS + zlib**, termasuk `<<<check_mk>>>`, `<<<mem>>>`, `<<<local>>>`, dan bagian **HW/SW Inventory** `win_*` / `lnx_*`). Tidak bergantung pada ICMP ping. | Server Linux/Windows yang menjalankan `cmkagent-rust` (mTLS multi-site maupun non-TLS) atau Checkmk Raw Agent di jaringan yang dapat diakses server/proxy. |
| **`push_agent`** | Agent mendorong payload teks Checkmk atau JSON ke `POST /api/v1/push/agent` dengan header `Authorization: Bearer <token>` (maks. 512 KB per request). | Perangkat di balik NAT/firewall atau endpoint dinamis yang hanya bisa melakukan koneksi keluar ke server. |
| **`snmp_device`** | Polling asinkron SNMPv2c / SNMPv3 (MD5/SHA1/SHA256 + AES128) menggunakan template OID YAML di direktori `templates/snmp/`. | Switch, router MikroTik/Ruijie, Access Point, UPS, dan printer jaringan (RFC 3805). |
| **`unifi_ap`** | Mengambil metrik kesehatan Access Point dan klien dari UniFi Network Controller REST API (`/api/s/{site}/stat/device`). | Monitoring Access Point UniFi terpusat. |
| **`icmp_only`** | Probe ICMPv4 asinkron berbatas concurrency (`NET_RAW`) untuk menghitung *packet loss* dan rata-rata latency (`rta`). | Perangkat pasif/IP kamera/host yang hanya perlu dipantau konektivitasnya. |
| **`satellite_proxy`** | Proxy cabang (`rustmon-proxy`) menarik data di LAN cabang lalu mengirim batch gzip ke `POST /api/v1/push/batch`. Mendukung failover otomatis `PROXY -> FALLBACK_DIRECT -> RECOVERY_STABILIZING`. | Monitoring kantor/gudang cabang lewat tunnel atau koneksi WAN tidak stabil. |

#### Catatan Khusus Mode Pull (`cmk_agent_pull`) & Multi-Site mTLS dengan `cmkagent-rust`

- Pada konfigurasi host, field **IP Address** dapat diisi IP saja (misalnya `192.0.2.50`, otomatis memakai port `6556`) atau `IP:port` (misalnya `192.0.2.50:16556`).
- Pastikan firewall di host target mengizinkan akses TCP `6556` dari IP `rustmon-server` (atau `rustmon-proxy`), serta port HTTPS receiver (default Compose **`8001`** untuk menghindari bentrok dengan port `8000` milik Checkmk) di server RustMon terbuka bila memakai mTLS.
- **Mode mTLS Multi-Site (Direkomendasikan — Checkmk & RustMon berjalan bersamaan):**
  RustMon menyediakan internal Root CA, HTTPS Agent Receiver Checkmk-kompatibel (default port `:8001` via Docker Compose / `:8000` jika dijalankan langsung, plus `discover-receiver` di `:8080`), dan dukungan banner `"16"` + zlib. Anda **tidak perlu** menonaktifkan TLS di Checkmk; daftarkan saja RustMon sebagai site tambahan sekali dari Administrator Prompt/PowerShell di host target:
  ```powershell
  "C:\Program Files\cmkagent\cmkagent.exe" register --server 192.0.2.10:8001 --site rustmon --user admin --hostname <HOST_ID> --trust-cert
  ```
  *(Mendukung juga `--server 192.0.2.10:8080` via auto-discovery port receiver aktif, maupun otentikasi token via `/agent-receiver/register_existing_token`.)*
- **Mode Non-TLS (Opsional):** Jika host target sengaja tidak memakai TLS (`[tls] mode = "disabled"`), `central_poller` otomatis menarik data sebagai plain TCP `6556`. Jika agent mengirim banner `"16"` namun belum terdaftar di RustMon, host tetap `UP` dan service `Check_MK_Agent` berstatus `CRIT` beserta perintah registrasi di halaman service host.
- **Memory & HW/SW Inventory:** Section `<<<mem>>>` otomatis menghasilkan service **`Memory`**, dan bagian hardware/software (`<<<win_os>>>`, `<<<win_system>>>`, `<<<win_bios>>>`, `<<<win_cpuinfo>>>`, `<<<win_disks>>>`, `<<<win_video>>>`, `<<<win_reg_uninstall>>>`, `<<<lnx_uname>>>`, `<<<lnx_packages>>>`) diekstrak ke service **`Check_MK_HW_SW_Inventory`** serta halaman **`📦 Inventory`** pada host terkait.

---

## Keamanan

- **Enkripsi *At-Rest*:** Kredensial SNMPv3, password SMTP, token bot Telegram/WhatsApp, dan kredensial UniFi dienkripsi dengan **AES-256-GCM** menggunakan `RUSTMON_MASTER_KEY` sebelum disimpan ke SQLite, serta tidak pernah dicetak di log atau respons API list.
- **Autentikasi & Sesi:** Password pengguna di-hash memakai **Argon2id**; sesi UI menggunakan token **JWT** pada *HttpOnly Cookie* (aktifkan `RUSTMON_COOKIE_SECURE=true` bila berada di belakang reverse proxy HTTPS).
- **API Token Terbatas Scope:** Token push disimpan hanya dalam bentuk hash **SHA-256** dan divalidasi berdasarkan `scope` (`agent_push` / `satellite_proxy`), `bound_host_id`, dan `branch_id`.
- **Anti-Panic Runtime:** Kebijakan workspace melarang `.unwrap()`, `.expect()`, dan `panic!()` di seluruh kode non-test untuk menjaga stabilitas layanan.

---

## Instalasi dengan Docker / OpenMediaVault (OMV)

### 1. Clone Repositori

```bash
git clone https://github.com/Dot-Dodik/rwrustcheck.git
cd rwrustcheck
```

### 2. Siapkan Konfigurasi `.env`

Salin template environment lalu isi kunci acak 64 karakter hex (`32 byte`):

```bash
cp .env.example .env
```

Buat dua secret acak menggunakan `openssl`:

```bash
openssl rand -hex 32   # untuk RUSTMON_MASTER_KEY
openssl rand -hex 32   # untuk RUSTMON_JWT_SECRET
```

Edit file `.env`:
- Isi `RUSTMON_MASTER_KEY` dan `RUSTMON_JWT_SECRET` dengan hasil `openssl rand -hex 32` yang berbeda.
- Isi `RUSTMON_ADMIN_PASSWORD` dengan password awal yang kuat untuk akun `RUSTMON_ADMIN_USER` (hanya dipakai saat inisialisasi database pertama kali).
- Atur `DATA_DIR` ke lokasi penyimpanan persisten Anda:
  - **Penting untuk OpenMediaVault (OMV):** Arahkan `DATA_DIR` langsung ke partisi asli `ext4` / `XFS` / SSD (misalnya `/srv/dev-disk-by-uuid-XXXX/docker/rustmon`), **JANGAN** mengarahkannya ke mount *MergerFS* karena SQLite WAL membutuhkan dukungan file locking & `mmap` POSIX langsung pada filesystem.

### 3. Siapkan Direktori Data & Template SNMP Awal

Karena `docker-compose.yml` me-mount volume `${DATA_DIR}/templates/snmp:/app/templates/snmp` agar edit template dari Web UI bersifat persisten, salin template bawaan ke direktori host sebelum menjalankan compose pertama kali:

```bash
source .env
mkdir -p "${DATA_DIR}/data" "${DATA_DIR}/templates/snmp"
cp -n templates/snmp/*.yaml "${DATA_DIR}/templates/snmp/"
```

### 4. Build & Jalankan Container

```bash
docker compose up -d --build
```

Container membutuhkan kapabilitas `NET_RAW` (sudah tercantum di `docker-compose.yml`) untuk polling ICMP asinkron.

### 5. Verifikasi Deployment

```bash
docker compose ps
docker compose logs --tail=30 rustmon
```

Pastikan status container `Up ... (healthy)`. Lalu buka browser ke:

```text
http://<IP_SERVER_ANDA>:8080
```

Login menggunakan `RUSTMON_ADMIN_USER` dan `RUSTMON_ADMIN_PASSWORD` yang Anda atur di `.env`.

### Cara Update ke Versi Terbaru

Database SQLite dan template SNMP di `${DATA_DIR}` tetap aman dan migrasi skema dijalankan otomatis saat startup:

```bash
cd rwrustcheck
git pull
docker compose up -d --build
docker image prune -f
```

---

## Development & Pengujian Lokal

### Prasyarat
- Rust toolchain (edition 2024)
- Node.js (hanya jika mengubah file sumber UI di `web-ui/src/`)

### Rebuild Static Web UI

Jika Anda mengubah `web-ui/src/app.js`, `web-ui/src/styles.css`, atau `web-ui/src/index.html`, jalankan script build agar asset ter-sync ke `crates/web-api/static/` (yang akan di-embed oleh `crates/web-api/build.rs`):

```bash
node web-ui/scripts/build.mjs
```

### Clippy & Test Suite

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## Dokumentasi Tambahan

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Topologi sistem dan batas antar crate.
- [docs/PRD.md](docs/PRD.md) — Spesifikasi kebutuhan produk dan desain fitur.
- [docs/PUSH_PROTOCOL.md](docs/PUSH_PROTOCOL.md) — Spesifikasi protokol HTTP push dan token otorisasi.
