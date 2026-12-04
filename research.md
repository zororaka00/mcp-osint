# Riset Repositori GitHub OSINT & Reverse WHOIS untuk `mcp-osint`

- **Tanggal riset:** 24 November 2026
- **Tujuan:** Memetakan fitur, sumber data, arsitektur, kualitas kode, lisensi, dan risiko keamanan dari daftar repositori OSINT & Reverse WHOIS sebagai fondasi perancangan `mcp-osint`.
- **Cakupan:** 8 repositori pada daftar utama + klarifikasi `kaylaasotoo/reverse-WHOIS` + penelusuran repo aktual untuk link 404 (`wolfpack1/whoisrecon`) + pemetaan ekosistem MCP OSINT dan ketersediaan nama paket npm.

---

## 1. Ringkasan Eksekutif & Temuan Kritis

Riset langsung terhadap metadata GitHub, dokumentasi, berkas lisensi, dan kode sumber menghasilkan **lima temuan kritis** yang wajib menjadi pegangan sebelum menulis satu baris kode pun untuk `mcp-osint`:

1. **Bahaya Lisensi — `Clats97/ClatScope` BUKAN Open Source:** Meskipun tersedia publik di GitHub, berkas `LICENSE`-nya adalah *Proprietary Software License Agreement* (closed-source) yang melarang keras penyalinan, modifikasi, rekayasa balik, maupun penggunaan kode/algoritma/dokumentasi di proyek lain (baik komersial maupun open source). Tiga repo lain berlisensi **GPL-3.0** (`X-osint`, `Mr.Holmes`, `buster`), dan dua repo **tanpa lisensi** (`kaylaasotoo/reverse-WHOIS`, `wolfpack1/whoisrecon`). Hanya 3 repo yang berlisensi **MIT** (`Xtrack`, `revwhoix`, `whoxyrm`). **Kesimpulan:** `mcp-osint` wajib dibangun 100% *clean-room* (tulis dari nol, berlisensi MIT).
2. **Bahaya Keamanan Rantai Pasok — `Whomrx666/Xtrack` Ter-obfuscate Penuh:** Meski berlisensi MIT dan aktif diperbarui (Oktober 2026), seluruh isi `Xtrack.py` (53 KB) dibungkus dalam `exec(zlib.decompress(base64.b64decode(...[::-1])))`. Kode tidak dapat diaudit secara transparan dan tidak aman untuk dijalankan atau diadaptasi; hanya daftar penyedia data publik di README-nya yang relevan sebagai referensi.
3. **Link 404 & Klarifikasi Repo:**
   - `https://github.com/MythicStack/whoisrecon` menghasilkan **404 Not Found** (tidak ada repositori tersebut di GitHub). Satu-satunya repositori bernama `whoisrecon` di GitHub adalah **`wolfpack1/whoisrecon`** (proyek lama 2013 berbasis Python 2 + Neo4j 1.8.1).
   - Sebaliknya, `https://github.com/kaylaasotoo/reverse-WHOIS` **benar-benar ada** di GitHub (0 bintang, fork dari `madhavmehndiratta/reverse-WHOIS`), tetapi hanya berupa skrip scraper HTML rapuh sepanjang 45 baris ke `viewdns.info`.
4. **Realitas Reverse WHOIS & Kerapuhan Scraper di 2026:** Pasca-GDPR, mayoritas data pendaftar (*registrant*) pada WHOIS/RDAP publik disamarkan (*redacted*). Akibatnya, Reverse WHOIS yang andal **tidak tersedia secara gratis di tingkat protokol**—harus lewat API terindeks berbayar/freemium (seperti WhoisXML API v2 atau Whoxy), sedangkan pendekatan *scraping* HTML (seperti `domaineye.com` di `buster` dan `viewdns.info` di `reverse-WHOIS`) sangat mudah rusak karena Cloudflare/anti-bot dan melanggar ToS.
5. **Peluang `mcp-osint` di npm:** Nama paket **`mcp-osint`** masih **tersedia** di npm registry (per 24 November 2026; `osint-mcp` sudah terpakai di versi `1.0.1`). Ada peluang kuat membangun MCP server OSINT yang **ramping, pasif, zero-API-key secara default** (RDAP, DNS/DoH, TLS, Certificate Transparency, HTTP security headers, IP/ASN) dengan modul **BYOK (Bring Your Own Key)** opsional untuk Reverse WHOIS yang dilengkapi pengaman kredit (*preview before purchase*).

---

## 2. Tabel Perbandingan Menyeluruh

### 2.1 Ringkasan Metadata & Status Repositori

| Repo | Kategori | Status GitHub | Stars / Forks | Bahasa | Update Terakhir | Lisensi | Kelayakan untuk `mcp-osint` |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| [Clats97/ClatScope](https://github.com/Clats97/ClatScope) | OSINT Serbaguna | Aktif | 1.619 / 227 | Python | 2025-11-19 | **Proprietary (Closed)** | **Dilarang salin** (risiko legal) |
| [Whomrx666/Xtrack](https://github.com/Whomrx666/Xtrack) | OSINT Serbaguna | Aktif | 77 / 7 | Python | 2026-10-13 | MIT | **Waspada** (`Xtrack.py` di-obfuscate) |
| [TermuxHackz/X-osint](https://github.com/TermuxHackz/X-osint) | OSINT Serbaguna | Aktif | 2.919 / 368 | Python | 2026-10-09 | GPL-3.0 | Inspirasi fitur saja (copyleft, monolitik) |
| [Lucksi/Mr.Holmes](https://github.com/Lucksi/Mr.Holmes) | OSINT Serbaguna | Aktif | 4.442 / 662 | Python | 2026-02-21 | GPL-3.0 | Inspirasi modularitas saja (copyleft, interaktif) |
| `MythicStack/whoisrecon` | Reverse WHOIS | **404 Not Found** | — | — | — | — | Tidak ditemukan (kemungkinan salah link) |
| [wolfpack1/whoisrecon](https://github.com/wolfpack1/whoisrecon) *(aktual)* | Reverse WHOIS / Graph | Usang | 6 / 0 | Python 2 | 2013–2025* | **Tidak ada** | Konsep *graph correlation* saja (kode obsolete) |
| [devanshbatham/revwhoix](https://github.com/devanshbatham/revwhoix) | Reverse WHOIS | Tidak aktif | 49 / 4 | Python | 2023-08-09 | **MIT** | **Tinggi** — pola `preview` → `purchase` & cursor |
| [MilindPurswani/whoxyrm](https://github.com/MilindPurswani/whoxyrm) | Reverse WHOIS | Tidak aktif | 175 / 21 | Go | 2024-03-31 | **MIT** | **Sedang** — referensi skema Whoxy (perbaiki bug) |
| [sham00n/buster](https://github.com/sham00n/buster) | Email & Rev. WHOIS | Usang | 1.447 / 209 | Python | 2020-03-26 | GPL-3.0 | Rendah — mayoritas endpoint mati |
| [kaylaasotoo/reverse-WHOIS](https://github.com/kaylaasotoo/reverse-WHOIS) | Reverse WHOIS | Usang (fork) | 0 / 0 | Python | 2020-04-03 | **Tidak ada** | Tidak layak (scraper HTML rapuh ke ViewDNS) |

*\*`wolfpack1/whoisrecon` dibuat pada 2013 berbasis Python 2.6/2.7 dan Neo4j 1.8.1.*

### 2.2 Matriks Kapabilitas Utama

| Repo | WHOIS / RDAP | Reverse WHOIS | DNS / Subdomain | IP / ASN | Email / Breach | Username / Sosial | Tanpa API Key (Core) | Bebas Scraping Rapuh |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `ClatScope` | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ *(Mini)* | — |
| `Xtrack` | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `X-osint` | — | — | ✓ | ✓ | ✓ | — | — *(butuh banyak key)* | — |
| `Mr.Holmes` | ✓ | — | ✓ | ✓ | ✓ | ✓ | — *(WHOIS butuh key)* | — |
| `wolfpack1/whoisrecon` | ✓ | ✓ *(graph)* | ✓ *(DNSDB)* | ✓ | — | — | — | ✓ |
| `revwhoix` | — | ✓ | — | — | — | — | — *(WhoisXML)* | ✓ |
| `whoxyrm` | — | ✓ | — | — | — | — | — *(Whoxy)* | ✓ |
| `buster` | — | ✓ *(DomainEye)* | — | — | ✓ | ✓ | ✓ *(terbatas/rusak)* | — |
| `kaylaasotoo/reverse-WHOIS` | — | ✓ *(ViewDNS)* | — | — | — | — | ✓ *(terblokir)* | — |

---

## 3. Analisis Mendalam per Repositori

### Bagian A — Alat OSINT Serbaguna

#### 1. `Clats97/ClatScope`
- **URL:** https://github.com/Clats97/ClatScope
- **Arsitektur:** Monolitik dalam satu berkas Python raksasa (`ClatScope Info Tool (1.21).py`, 238 KB) plus varian ringan (`ClatScope Mini (1.01).py`, 91 KB) dan kamus `passwords.txt` (86 KB). Dijalankan lewat menu CLI interaktif.
- **Cakupan Fitur (dari README):** Mengklaim 70+ fitur termasuk IP geolocation, WHOIS, DNS (`A`/`CNAME`/`MX`/`NS`), Reverse DNS, DNSBL, SSL, web crawler (`robots.txt`/`sitemap.xml`), parsing nomor telepon, breach check (Have I Been Pwned), analisis metadata file (EXIF/PDF/Office/Audio), username search (250+ situs), skip tracing, hingga pencarian kapal (MMSI) & pesawat.
- **Sumber Data & API:** Bergantung pada banyak API berbayar/pihak ketiga (Perplexity, HIBP, Hunter, Hudson Rock, Castrick, Predicta, RapidAPI, IPStack, NumVerify, Truecaller). Penulis juga menjual paket langganan bulanan dengan skrip berisi API key yang melacak IP & User-Agent pengguna.
- **Temuan Kritis & Catatan Legal:**
  - `LICENSE` adalah **Proprietary Software License Agreement (Closed Source)** yang secara eksplisit melarang salinan, karya turunan, *reverse engineering*, maupun penggunaan ulang algoritma/dokumentasi di proyek lain.
  - Untuk menjaga kebersihan hukum (*clean-room*), berkas `.py` ClatScope **tidak diinspeksi** dalam riset ini.
- **Pelajaran untuk `mcp-osint`:** Memisahkan mode **tanpa API key** (seperti konsep *Mini*) dan mode **API key opsional** sangat disukai pengguna, tetapi ruang lingkup 70+ fitur acak (seperti enkripsi AES, generator identitas palsu, skip trace) justru membuat *tool surface* MCP membengkak dan boros token konteks AI.

#### 2. `Whomrx666/Xtrack`
- **URL:** https://github.com/Whomrx666/Xtrack
- **Arsitektur:** Satu berkas utama `Xtrack.py` (53 KB) + `install.py` (7,7 KB), menu terminal interaktif bertema neon cyberpunk.
- **Cakupan Fitur (dari README):** 30 modul "Pure OSINT" tanpa port scanning/eksploitasi: IP intelligence (GeoIP + RDAP/RIR + BGP/ASN + DNSBL + Reverse DNS), WHOIS dengan fallback RDAP, 19 jenis record DNS + SPF/DKIM/DMARC, Subdomain Finder multi-sumber (`crt.sh`, HackerTarget, AlienVault OTX, `urlscan.io`), Reverse IP, SSL cert intel, HTTP security headers, deteksi teknologi web, Gravatar, email breach (`xposedornot`, `emailrep`), crypto wallet, dan live scraper media sosial (Instagram 8-method, TikTok, X, Reddit, YouTube, Twitch, Telegram, GitHub).
- **Sumber Data Gratis yang Dicatat di README:** `ipwho.is`, `ip-api`, `rdap.org`, `bgpview`, `dns.google`, `cloudflare-dns`, `crt.sh`, `hackertarget`, `alienvault`, `urlscan`, `xposedornot`, `emailrep`, `api.github.com`.
- **Temuan Kritis Keamanan:**
  - Seluruh isi `Xtrack.py` di-obfuscate penuh menggunakan:
    ```python
    _=lambda __:__import__('zlib').decompress(__import__('base64').b64decode(__[::-1]));
    exec((_)(b'...'))
    ```
  - Pola `exec(...)` atas payload terkompresi/terbalik di repo "MIT" merupakan bendera merah keamanan rantai pasok (*supply-chain red flag*): tidak bisa diaudit, berisiko menyembunyikan telemetri atau perilaku tak terduga. Kode **tidak didekode maupun dijalankan**.
- **Pelajaran untuk `mcp-osint`:** Konsep **"Pure Passive OSINT + Zero API Key Default"** dengan kombinasi sumber publik (`rdap.org`, DoH `dns.google`/`cloudflare-dns`, `crt.sh`, inspeksi TLS & header HTTP langsung) sangat cocok diadopsi secara *clean-room*—namun **hindari** scraper media sosial (Instagram/TikTok/X) yang melanggar ToS dan selalu rusak.

#### 3. `TermuxHackz/X-osint`
- **URL:** https://github.com/TermuxHackz/X-osint
- **Arsitektur:** Satu skrip eksekusi `xosint` (116 KB) berbasis menu angka interaktif, dilengkapi `setup.sh`, `google_Dorks.txt` (445 KB), dan dependensi campuran (`Flask`, `spacy`, `stripe`, `tkinter`, `ping3`, `speedtest-cli`, `googlesearch-python`, `cryptography`).
- **Cakupan Fitur:** IP/Email/Phone OSINT, ekstraksi metadata file/gambar, host/port finder, subdomain enumeration, CVE finder, DNS lookup/reverse, VIN kendaraan (database pemerintah AS), ProtonMail OSINT (PGP key & cek VPN), cek InfoStealer (Hudson Rock Cavalier), analisis teks NLP (`spacy`), dan Google Dorks.
- **API Key yang Dibutuhkan:** 7 layanan eksternal (Shodan, Hunter, OpenCage, Google CSE, Google Cloud, NumVerify, Vonage).
- **Kelemahan & Catatan Menarik:**
  - Lisensi **GPL-3.0** (copyleft).
  - Dependensi sangat berat dan tidak relevan dengan inti OSINT (mis. `stripe`, `tkinter`, `spacy`, `speedtest-cli`), sering menyebabkan gagal instalasi (terutama `cryptography` butuh Rust di Termux).
  - Mencampur OSINT pasif dengan probing aktif (port scanning, SMTP enumeration).
  - **Catatan jujur di README:** Geolokasi nomor telepon lewat OpenCage hanyalah *forward geocoding* dari nama negara—mengembalikan titik tengah negara, bukan lokasi fisik ponsel. Ini penting dicatat agar `mcp-osint` tidak pernah mengklaim "melacak lokasi nomor telepon" secara menyesatkan.

#### 4. `Lucksi/Mr.Holmes`
- **URL:** https://github.com/Lucksi/Mr.Holmes
- **Arsitektur:** Paling terstruktur di antara empat repo serbaguna—memisahkan modul ke `Core/` (`Searcher_website.py`, `E_Mail.py`, `Searcher_phone.py`, `Searcher_person.py`, `Dork.py`, `Port_Scanner.py`), daftar situs berbasis JSON di `Site_lists/`, konfigurasi di `Configuration/`, terjemahan multi-bahasa di `Lang/`, serta GUI web lokal (PHP/Leaflet/PDF/QR transfer).
- **Sumber Data Domain & Email (terverifikasi di kode):**
  - WHOIS domain: `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=...&domainName=...&outputFormat=JSON`
  - Reputasi domain: `https://domain-reputation.whoisxmlapi.com/api/v2`
  - Verifikasi email: `https://emailverification.whoisxmlapi.com/api/v3`
  - GeoIP & peta: `http://ip-api.com/json/` (HTTP plaintext!) dan `nominatim.openstreetmap.org`.
- **Kelemahan untuk Diadaptasi ke MCP:**
  - Lisensi **GPL-3.0**.
  - Sangat terikat pada alur interaktif CLI (`int(input(...))` bertingkat di dalam setiap fungsi), banyak `sleep(2)`–`sleep(5)` buatan, menulis laporan langsung ke folder `GUI/Reports/...`, serta pengecualian ditelan diam-diam (`except Exception as e: pass`).
  - Membutuhkan PHP untuk GUI dan `wkhtmltopdf`/`pdfkit` untuk ekspor PDF.
- **Pelajaran untuk `mcp-osint`:** Pemisahan *data catalog* deklaratif (daftar sumber/endpoint terpisah dari logika eksekusi) dan dukungan korelasi graf/laporan terstruktur adalah ide bagus, tetapi seluruh fungsi inti harus berupa pustaka *pure async* tanpa I/O interaktif, tanpa `sleep` artifisial, dan selalu mengembalikan JSON terstruktur.

---

### Bagian B — Alat Khusus Reverse WHOIS

#### 5. `MythicStack/whoisrecon` (404) & Repo Aktual `wolfpack1/whoisrecon`
- **Status Link Screenshot:** `https://github.com/MythicStack/whoisrecon` → **HTTP 404 Not Found**. Pencarian GitHub hanya menemukan satu repo bernama `whoisrecon`: **[wolfpack1/whoisrecon](https://github.com/wolfpack1/whoisrecon)**.
- **Arsitektur `wolfpack1/whoisrecon`:** Proyek lama (2013) dengan 4 skrip Python (`whoisrecon_main.py`, `dnsdbclient.py`, `simple_search.py`, `dns.conf`) tanpa lisensi.
- **Cara Kerja:** Mengambil data WHOIS XML dari Hexillion/CentralOPS (berbayar, kredensial ditaruh langsung di URL HTTP plaintext) + DNS pasif dari ISC DNSDB API, lalu memasukkan entitas (domain, registrant, email, telepon, IP) ke **Neo4j 1.8.1** via `py2neo` untuk memetakan relasi antar-aset.
- **Kelemahan:** Python 2.6/2.7, `urllib2`, Neo4j 1.8.1, layanan CentralOPS/Hexillion & ISC DNSDB lama, tanpa lisensi.
- **Pelajaran untuk `mcp-osint`:** Meski kodenya sudah usang, **gagasan utamanya sangat relevan untuk AI Agent**: mengubah hasil lookup menjadi **entitas & relasi (*pivot graph*)** — misalnya dari 1 domain → temukan nameserver, MX, organisasi sertifikat TLS, IP/ASN, dan domain terkait, sehingga LLM dapat melakukan investigasi berlapis (*pivoting*) secara sistematis.

#### 6. `devanshbatham/revwhoix`
- **URL:** https://github.com/devanshbatham/revwhoix
- **Lisensi:** **MIT**
- **Arsitektur:** Paket Python kecil dan bersih (`revwhoix/revwhoix.py`, 6,1 KB). Satu-satunya alat Reverse WHOIS yang paling rapi secara pola API.
- **Mekanisme API (terverifikasi di kode):**
  - Endpoint: `POST https://reverse-whois.whoisxmlapi.com/api/v2`
  - **Langkah 1 (Preview — hemat kredit):** Mengirim payload `{"apiKey", "searchType": "current", "mode": "preview", "punycode": true, "basicSearchTerms": {"include": [keyword]}}` dan mengecek `domainsCount != 0`.
  - **Langkah 2 (Purchase + Cursor Pagination):** Jika ada hasil, mengirim `mode: "purchase"`. Jika `domainsCount >= 10000`, melakukan paginasi dengan field `searchAfter: nextPageSearchAfter`.
- **Cacat Kode yang Harus Dihindari di `mcp-osint`:**
  1. `f.read()` pada `~/.config/whoisxml.conf` **tanpa `.strip()`** (newline di akhir file akan merusak API key) dan file tidak ditutup (`with open`).
  2. Paginasi memakai **rekursi tanpa batas** (`execute()` memanggil dirinya sendiri tanpa `maxPages` atau batas kredit)—berbahaya jika dipakai AI agent karena bisa menguras kuota API.
  3. Mengacak daftar User-Agent browser usang (IE8–IE11, Chrome 44–60) saat memanggil JSON API resmi.
  4. `bare except:` menyembunyikan status HTTP (401/402/429) dan `setup.py` lupa mencantumkan `install_requires=['requests']` (plus `version=1.0` berupa float).
- **Pelajaran untuk `mcp-osint`:** Pola **2 tahap (`preview` default, `purchase` hanya jika diminta eksplisit)** sangat krusial untuk MCP agar AI tidak tanpa sengaja menghabiskan kredit berbayar pengguna!

#### 7. `MilindPurswani/whoxyrm`
- **URL:** https://github.com/MilindPurswani/whoxyrm
- **Lisensi:** **MIT**
- **Arsitektur:** CLI Go tunggal (`main.go`, 5,2 KB) dengan `.goreleaser.yaml`.
- **Mekanisme API (terverifikasi di kode):**
  - Mendukung 4 jenis pencarian ke Whoxy Reverse WHOIS API:
    - `-company-name`, `-name`, `-email` → `mode=micro` (mengembalikan `domain_name`, `create_date`, `update_date`, `expiry_date`, `registrar_name`, `total_pages`).
    - `-keyword` → `mode=domains` (mengembalikan daftar domain dipisah koma dalam jumlah besar).
  - Mengenali kasus saldo habis: `status == 0 && status_reason == "Zero Account Balance"`.
- **Cacat Keamanan & Bug Kritis di Kode:**
  1. **Kebocoran API Key via HTTP Plaintext:** URL dibangun dengan `http://api.whoxy.com/?key=...` (bukan `https://`), mengirim `WHOXY_API_KEY` tanpa enkripsi!
  2. **Bug Paginasi Fatal:** Flag `-result-count` default `-1`, langsung dikirim sebagai `&page=-1` pada request pertama, lalu jika `pageCount > 1` program melakukan loop `i := 1; i <= pageCount` (mengambil ulang dari halaman 1 dan mengabaikan batas `-result-count`).
  3. Menggunakan `io/ioutil` (deprecated), tidak memanggil `defer resp.Body.Close()`, tidak ada HTTP timeout, dan langsung `log.Fatal` (mencetak URL beserta API key jika error!).
- **Pelajaran untuk `mcp-osint`:** Whoxy adalah penyedia Reverse WHOIS berbiaya terjangkau yang bagus sebagai opsi provider kedua setelah WhoisXML, **asalkan** wajib via HTTPS, `WHOXY_API_KEY` disensor (*redacted*) dari pesan error/log, ada HTTP timeout, dan batas `maxPages` ditegakkan ketat.

#### 8. `sham00n/buster`
- **URL:** https://github.com/sham00n/buster
- **Lisensi:** **GPL-3.0** (catatan: `setup.py` konflik karena mencantumkan classifier `BSD License` sekaligus `license="GNU GPLv3"`).
- **Arsitektur:** Paket Python untuk *email reconnaissance* (`buster/lib/validate_email.py` + 12 modul di `buster/lib/modules/`, menggunakan `grequests`/`gevent`).
- **Mekanisme Reverse WHOIS & Email (terverifikasi di kode):**
  - Reverse WHOIS dilakukan lewat `domaineye.py` dengan **scraping HTML** `https://domaineye.com/reverse-whois/<email>` (`BeautifulSoup` mencari `div.queryResults > div.column > a`).
  - Modul lain memanggil: `emailrep.io`, `haveibeenpwned.com/api/v2/pasteaccount/`, `darksearch.io`, `digibody.avast.com/v1/web/leaks`, `api.github.com/search/users?q=...in:email`, `gravatar`, `myspace`, `skype`, `twint` (Twitter), `hunter.io`.
- **Status di 2026 (Mayoritas Mati/Usang):**
  - HIBP API **v2 sudah dimatikan sejak 2019** (v3 mewajibkan API key berbayar).
  - `twint` sudah tidak berfungsi pasca perubahan autentikasi X/Twitter.
  - `darksearch.io` dan `myspace`/`skype` scraping tidak lagi relevan/stabil.
  - `emailrep.io` kini membatasi keras akses tanpa API key—padahal di `validate_email.py`, jika `emailrep.io` bukan HTTP 200, seluruh validasi langsung berhenti dengan `emailrep_limit_reached = True`.
  - `domaineye.com` rawan blokir/perubahan DOM.
- **Pelajaran untuk `mcp-osint`:** Jangan pernah membuat satu penyedia pihak ketiga menjadi *single point of failure* untuk seluruh pipeline, jangan bergantung pada endpoint *undocumented*/scraping, dan fokuskan Email OSINT pasif yang legal serta stabil (validasi sintaks + MX/SPF/DMARC/BIMI + Gravatar SHA-256 + opsional GitHub public email / HIBP v3 BYOK).

#### 9. `kaylaasotoo/reverse-WHOIS`
- **URL:** https://github.com/kaylaasotoo/reverse-WHOIS (fork dari `madhavmehndiratta/reverse-WHOIS`)
- **Status:** Repo **eksis** di GitHub (berbeda dari catatan di screenshot), tetapi 0 bintang, terakhir diperbarui April 2020, dan **tanpa berkas `LICENSE`**.
- **Implementasi (`main.py`, 45 baris):** Melakukan `requests.get("https://viewdns.info/reversewhois/?q=" + key)` dengan User-Agent Firefox 71 hardcoded, mem-parsing tabel ke-4 (`findAll('table')[3]`) dengan `html5lib` (yang bahkan tidak ditulis di README), tanpa URL encoding, dan menangkap semua error dengan `except:`.
- **Kelemahan:** ViewDNS melindungi halaman webnya dengan proteksi anti-bot/Cloudflare dan menyediakan API resmi berbayar (`api.viewdns.info`). Scraping HTML mentah tidak layak dipakai di proyek open-source modern.

---

## 4. Analisis Lisensi, Keamanan, dan Risiko Legal

| Kategori Lisensi | Repositori | Dampak Hukum & Rekomendasi |
| :--- | :--- | :--- |
| **Proprietary / Closed Source** | `Clats97/ClatScope` | **Larangan total** menyalin kode, algoritma, atau teks dokumentasi. Tidak disentuh. |
| **Tanpa Lisensi (All Rights Reserved)** | `kaylaasotoo/reverse-WHOIS`, `wolfpack1/whoisrecon` | Secara hukum hak cipta default tidak memberi izin salin/modifikasi. Hanya ambil pelajaran konseptual umum. |
| **GPL-3.0 (Strong Copyleft)** | `TermuxHackz/X-osint`, `Lucksi/Mr.Holmes`, `sham00n/buster` | Jika menyalin kode, seluruh `mcp-osint` wajib ikut GPL-3.0 (tidak kompatibel dengan MIT). |
| **MIT (Permissive)** | `devanshbatham/revwhoix`, `MilindPurswani/whoxyrm`, `Whomrx666/Xtrack`* | Boleh dijadikan referensi bebas; khusus `Xtrack`, **wajib hindari** kode karena ter-obfuscate penuh. |

**Keputusan Legal untuk `mcp-osint`:** Bangun **100% *clean-room* di bawah lisensi MIT** (konsisten dengan seluruh 11 repositori lain di `C:/Project/opensource/`).

---

## 5. Realitas Teknis OSINT & Reverse WHOIS di 2026

Sebelum menentukan daftar fitur `mcp-osint`, ada empat kenyataan teknis yang menentukan keberhasilan alat OSINT di lingkungan MCP:

1. **RDAP adalah Pengganti Resmi WHOIS:** Protokol WHOIS (port 43) menghasilkan teks bebas tidak terstandar dan mulai ditinggalkan di banyak TLD modern (`.dev`, `.app`, gTLD ICANN pasca-2025). **RDAP (RFC 9082/9083)** menggunakan HTTPS + JSON terstruktur + *IANA bootstrap registry* (`data.iana.org/rdap/dns.json`, `ipv4.json`, `ipv6.json`, `asn.json`)—**100% gratis, tanpa API key, tanpa scraping**. WHOIS port 43 cukup menjadi fallback opsional untuk ccTLD lama yang belum menyediakan RDAP.
2. **Dampak GDPR pada Reverse WHOIS:** Mayoritas domain publik saat ini menyembunyikan nama/email pendaftar. Karena itu, **Reverse WHOIS historis & terindeks memang membutuhkan API penyedia komersial/freemium** (WhoisXML API v2, Whoxy, atau ViewDNS API). Untuk pengguna **tanpa API key**, nilai terbesar datang dari teknik *pivoting* pasif non-WHOIS:
   - **Certificate Transparency (`crt.sh`)** → menemukan subdomain & domain terkait melalui *Subject Alternative Names (SAN)* dan organisasi sertifikat.
   - **DNS & Email Posture** (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`, `SPF`, `DMARC`, `MTA-STS`) → menemukan infrastruktur bersama (*shared NS/MX/IP*).
   - **TLS Handshake & HTTP Security Headers** → inspeksi langsung ke target tanpa API pihak ketiga (SANs, issuer, masa berlaku, HSTS/CSP/redirect chain).
   - **IP / ASN / RDAP RIR** → pemetaan blok CIDR, organisasi jaringan, Reverse DNS (PTR), dan DNSBL opsional.
3. **Bahaya Ekonomi AI Agent pada API Berbayar:** Jika MCP server langsung memanggil `mode=purchase` pada Reverse WHOIS, satu prompt AI yang luas bisa menghabiskan ratusan kredit dalam hitungan detik. Maka **mode `preview` wajib menjadi default**, dan `purchase` hanya berjalan dengan parameter eksplisit (`confirmPurchase: true` + `maxPages`).
4. **Etika & Keamanan Eksekusi:**
   - **Pure Passive OSINT:** Tidak menyertakan port scanner, brute-force direktori, atau eksploitasi.
   - **Proteksi SSRF:** Setiap tool yang mengambil header HTTP/TLS atau `robots.txt` wajib memblokir IP privat/loopback/link-local (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `::1`, `fc00::/7`) setelah resolusi DNS.
   - **Redaksi Rahasia:** API key (`WHOISXML_API_KEY`, `WHOXY_API_KEY`) tidak boleh pernah muncul di pesan error, stack trace, atau output tool MCP.

---

## 6. Lanskap Ekosistem MCP OSINT & Peluang Diferensiasi

Dari penelusuran ekosistem MCP (per 24 November 2026):

| Proyek Eksisting | Bahasa / Distribusi | Cakupan Utama | Celah / Keterbatasan |
| :--- | :--- | :--- | :--- |
| `clareliguori/rdap-mcp-server` (`rdap-mcp`) | Node/npm | RDAP domain, IP, ASN | Sangat sempit (hanya RDAP, tanpa DNS/CT/TLS/Reverse WHOIS). |
| `OpenOSINT/OpenOSINT` | Python / PyPI (`uvx`) | Framework OSINT besar (email, username, breach, WHOIS/RDAP, DNS) | Berat, berbasis ekosistem Python/uv, permukaan tool luas. |
| `badchars/osint-mcp-server` | Python / GitHub | Agregator puluhan API (Shodan, VT, Censys, SecurityTrails, dll.) | Sangat bergantung pada banyak API key berbayar. |
| `CloudWaddie/osint-mcp` | GitHub | IP intel, WHOIS/RDAP, `crt.sh`, Wayback | Konfigurasi multi-API cukup kompleks. |
| `@superadnim/osint-mcp-server` | Node/npm (scoped) | People search, phone, email, username, domain | Cenderung mencampur pencarian data pribadi/scraping. |

**Posisi Diferensiasi Ideal untuk `mcp-osint`:**
- **Nama paket npm tersedia:** `mcp-osint` (unscoped, mudah dipasang via `npx -y mcp-osint`) + `io.github.zororaka00/mcp-osint` untuk MCP Registry.
- **Stack konsisten dengan portofolio Anda (`mcp-kritisi`, `mcp-size`):** TypeScript (Node.js ≥18/20, ESM, `zod`, `@modelcontextprotocol/sdk`), zero atau minimal runtime dependency, *token-efficient* (kontrak schema ringkas), dengan `server.json` & CI lengkap sejak hari pertama.
- **Fokus Tajam ("Infrastructure & Domain OSINT + Safe Reverse WHOIS"):** Tidak mencoba menjadi 70-fitur "hacking toolkit" atau *people doxxing tool*; fokus pada **domain, RDAP/WHOIS, Reverse WHOIS aman (preview-first), DNS/email posture, CT logs, TLS/HTTP posture, IP/ASN, dan entity pivoting**.

---

## 7. Rekomendasi Arsitektur Awal `mcp-osint`

```mermaid
flowchart LR
  Agent["AI Agent / MCP Client"] --> Server["mcp-osint (stdio MCP Server)"]
  Server --> Guard["Policy & Safety Layer (SSRF Block, Rate Limit, Redaction, Credit Guard)"]

  Guard --> Free["Layer 1: Passive Zero-Key Core"]
  Guard --> Byok["Layer 2: Opt-in BYOK Reverse WHOIS"]

  Free --> RDAP["RDAP + WHOIS Fallback (Domain, IP, ASN)"]
  Free --> DNS["DNS & Email Auth (A/AAAA/MX/NS/TXT/SPF/DMARC)"]
  Free --> CT["Certificate Transparency (crt.sh SAN & Subdomains)"]
  Free --> Net["Direct TLS Cert & HTTP Security Headers"]
  Free --> Pivot["Entity Correlation / Pivot Summary"]

  Byok --> WXML["WhoisXML API v2 (Preview Default -> Explicit Purchase)"]
  Byok --> Whoxy["Whoxy HTTPS API (company / name / email / keyword)"]
```

### Usulan Daftar MCP Tools v1.0 (Ramping & Terfokus — 8 Tools)

| Tool | Mode / API Key | Fungsi Utama |
| :--- | :--- | :--- |
| `domain_registration` | Gratis (Zero-Key) | Lookup **RDAP** (via IANA bootstrap) dengan fallback WHOIS port-43 untuk ccTLD lama; normalisasi tanggal, status EPP, registrar, nameserver, dan status redaksi privasi. |
| `dns_email_posture` | Gratis (Zero-Key) | Query DNS (`A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `SOA`, `CAA`) + analisis keamanan email (`SPF`, `DMARC`, `DKIM` selector opsional, `BIMI`, `MTA-STS`). |
| `cert_transparency_search` | Gratis (Zero-Key) | Query `crt.sh` (dengan deduplikasi, filter wildcard/expired, dan batas output) untuk menemukan subdomain serta domain terkait di sertifikat TLS. |
| `web_tls_profile` | Gratis (Zero-Key) | Inspeksi pasif sertifikat TLS (issuer, SANs, expiry, fingerprint) dan HTTP security headers (`HSTS`, `CSP`, `X-Frame-Options`, `robots.txt`, `security.txt`) dengan **SSRF guard**. |
| `ip_asn_intel` | Gratis (Zero-Key) | Lookup RDAP IP/ASN + Reverse DNS (PTR) + informasi organisasi/CIDR jaringan (plus cek DNSBL opsional). |
| `email_passive_check` | Gratis (Zero-Key) | Validasi sintaks, pengecekan domain MX/disposable/SPF/DMARC, hash Gravatar (SHA-256), dan profil publik GitHub (tanpa scraping ilegal). |
| `reverse_whois_lookup` | **Opt-in BYOK** (`WHOISXML_API_KEY` / `WHOXY_API_KEY`) | Reverse WHOIS berdasarkan nama, organisasi, email, atau kata kunci. **Default `mode: "preview"`** (hanya hitung jumlah domain tanpa membakar kredit purchase); wajib `confirmPurchase: true` + `maxPages` untuk mengambil daftar domain. |
| `domain_pivot_report` | Gratis + BYOK opsional | Menggabungkan hasil `domain_registration`, `dns_email_posture`, `cert_transparency_search`, dan `ip_asn_intel` menjadi graf entitas terstruktur (JSON / ringkasan Markdown) untuk investigasi lanjutan. |

### Daftar Hal yang Sengaja Di Luar Cakupan (*Non-Goals* v1.0)
- Tidak ada port scanning, vulnerability exploitation, atau brute-force subdomain wordlist.
- Tidak ada *live scraping* media sosial (Instagram, TikTok, X/Twitter, LinkedIn, Truecaller) yang melanggar ToS dan rawan CAPTCHA.
- Tidak ada fitur *people doxxing* / *skip tracing* / klaim geolokasi GPS dari nomor telepon.
- Tidak ada penyimpanan lokal rahasia secara plaintext; seluruh API key lewat *environment variables* dan selalu disensor di output/error.

---

## 8. Batasan Riset & Hal yang Tidak Dieksekusi

- **Kode sumber `Clats97/ClatScope` tidak diinspeksi:** Hanya metadata GitHub, `README.md`, `requirements.txt`, dan `LICENSE` yang dibaca agar menghormati larangan *reverse engineering* dan penyalinan pada lisensi proprietary-nya.
- **Payload obfuscated `Whomrx666/Xtrack` tidak didekode maupun dijalankan:** Hanya diverifikasi bahwa `Xtrack.py` memakai wrapper `exec(zlib/base64)` dan fitur/sumbernya dirujuk dari `README.md`.
- **API berbayar pihak ketiga tidak diuji langsung dengan panggilan live:** Verifikasi endpoint WhoisXML API v2, Whoxy, ViewDNS, dan DomainEye dilakukan berdasarkan pembacaan kode sumber repositori dan dokumentasi publik, tanpa memakai API key berbayar.