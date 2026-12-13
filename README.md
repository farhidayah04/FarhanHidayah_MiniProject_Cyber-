# Bug Bounty Report — OWASP NodeGoat (Cybersecurity Study Jam)

* **Nama Peserta:** Farhan Hidayah
* **NIM:** 240102029
* **Komunitas:** GDG on Campus Universitas Widyatama — Cybersecurity Track
* **Target Pengujian:** OWASP NodeGoat (`http://localhost:4000` — Local Environment)
* **Metodologi:** OWASP Top 10 (2021)

---

## Ringkasan Temuan Kerentanan

| No | Nama Kerentanan | Kategori OWASP Top 10 | Endpoint | Severity | Skor CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Missing Function Level Access Control | A01:2021 – Broken Access Control | `GET /benefits` | **High** | `7.5` |
| 2 | Server-Side JavaScript Injection (RCE) | A03:2021 – Injection | `POST /contributions` | **Critical** | `9.8` |
| 3 | Server-Side Request Forgery (SSRF) | A10:2021 – Server-Side Request Forgery | `GET /research` | **High** | `7.5` |
| 4 | Weak Password Policy & Missing Rate Limiting | A07:2021 – Identification and Authentication Failures | `POST /signup`, `POST /login` | **Medium** | `5.3` |

---

## Temuan 1: Missing Function Level Access Control pada Halaman Admin Benefits

### 1. Summary & Severity
* **Kategori OWASP:** A01:2021 – Broken Access Control
* **Endpoint Terdampak:** `GET /benefits`
* **Severity:** High
* **Skor CVSS v3.1:** `7.5` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)

### 2. Steps to Reproduce
1. Masuk ke aplikasi menggunakan akun pengguna standar (`user1` / `User1_123`) yang tidak memiliki hak akses administrator (`isAdmin: false`).
2. Amati bilah navigasi samping; menu **Benefits** tidak ditampilkan bagi pengguna standar.
3. Akses langsung endpoint administrator melalui bilah alamat browser dengan permintaan HTTP berikut:
   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<session_cookie_user1>
   ```
4. Server tidak menolak permintaan (`403 Forbidden`), melainkan memberikan respons `200 OK` dan menampilkan seluruh data internal karyawan pada halaman Benefits.

**Proof of Concept (PoC):**
![PoC 1 - Broken Access Control Benefits](assets/poc-1.png)

### 3. Impact & Remediation
* **Impact:** Setiap pengguna biasa yang telah terautentikasi dapat mengakses halaman khusus administrator dan melihat data sensitif karyawan lain tanpa otorisasi yang sah.
* **Remediation (Diff Before/After pada `app/routes/index.js`):**
  ```diff
  - app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
  + app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
  ```
  Tambahkan middleware validasi hak akses administrator sebelum memproses rute `/benefits`:
  ```javascript
  const isAdmin = (req, res, next) => {
      if (req.session && req.session.isAdmin) {
          return next();
      }
      return res.status(403).send("Access Denied: Admin privileges required.");
  };
  ```

---

## Temuan 2: Server-Side JavaScript Injection (RCE) pada Fitur Contributions

### 1. Summary & Severity
* **Kategori OWASP:** A03:2021 – Injection
* **Endpoint Terdampak:** `POST /contributions`
* **Severity:** Critical
* **Skor CVSS v3.1:** `9.8` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)

### 2. Steps to Reproduce
1. Masuk ke aplikasi dan buka menu **Contributions** (`http://localhost:4000/contributions`).
2. Masukkan payload JavaScript `res.end(process.version)` pada parameter `preTax` yang diproses secara tidak aman menggunakan fungsi `eval()` di sisi server:
   ```http
   POST /contributions HTTP/1.1
   Host: localhost:4000
   Content-Type: application/x-www-form-urlencoded

   preTax=res.end(process.version)&afterTax=5&roth=5
   ```
3. Klik tombol **Submit**.
4. Server mengeksekusi kode JavaScript tersebut secara langsung dan menampilkan versi runtime Node.js dari server ke layar browser.

**Proof of Concept (PoC):**
![PoC 2 - Server-Side JS Injection Contributions](assets/poc-2.png)

### 3. Impact & Remediation
* **Impact:** Penyerang dapat mengeksekusi kode JavaScript arbitrer secara langsung di server Node.js (*Remote Code Execution*), membaca informasi internal sistem, hingga mengambil alih kendali penuh atas server aplikasi.
* **Remediation (Diff Before/After pada `app/routes/contributions.js`):**
  ```diff
  - const preTax = eval(req.body.preTax);
  - const afterTax = eval(req.body.afterTax);
  - const roth = eval(req.body.roth);
  + const preTax = parseInt(req.body.preTax, 10);
  + const afterTax = parseInt(req.body.afterTax, 10);
  + const roth = parseInt(req.body.roth, 10);
  ```

---

## Temuan 3: Server-Side Request Forgery (SSRF) pada Fitur Research

### 1. Summary & Severity
* **Kategori OWASP:** A10:2021 – Server-Side Request Forgery (SSRF)
* **Endpoint Terdampak:** `GET /research`
* **Severity:** High
* **Skor CVSS v3.1:** `7.5` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)

### 2. Steps to Reproduce
1. Masuk ke aplikasi dan buka menu **Research** (`http://localhost:4000/research`).
2. Ubah parameter `url` dan `symbol` pada query string untuk mengarahkan server melakukan permintaan HTTP ke layanan internal (`localhost`):
   ```http
   GET /research?symbol=login&url=http://localhost:4000/ HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<session_cookie>
   ```
3. Server menerima parameter tersebut tanpa validasi daftar domain yang diizinkan (*allowlist*) dan merender konten halaman internal di dalam respons halaman Research.

**Proof of Concept (PoC):**
![PoC 3 - SSRF Research](assets/poc-3.png)

### 3. Impact & Remediation
* **Impact:** Penyerang dapat memanfaatkan server sebagai perantara (*proxy*) untuk memindai port internal, mengakses layanan internal yang tidak terekspos ke publik, atau membaca metadata instance cloud.
* **Remediation (Diff Before/After pada `app/routes/research.js`):**
  ```diff
  - const url = req.query.url + req.query.symbol;
  - needle.get(url, (error, newResponse, body) => { ... });
  + const allowedHost = "[https://finance.yahoo.com](https://finance.yahoo.com)";
  + const symbol = encodeURIComponent(req.query.symbol || "AAPL");
  + const safeUrl = `${allowedHost}/quote/${symbol}`;
  + needle.get(safeUrl, (error, newResponse, body) => { ... });
  ```

---

## Temuan 4: Weak Password Policy & Missing Rate Limiting pada Autentikasi

### 1. Summary & Severity
* **Kategori OWASP:** A07:2021 – Identification and Authentication Failures
* **Endpoint Terdampak:** `POST /signup` dan `POST /login`
* **Severity:** Medium
* **Skor CVSS v3.1:** `5.3` (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)

### 2. Steps to Reproduce
1. Buka halaman pendaftaran (`http://localhost:4000/signup`) dan daftarkan akun baru (`farhantest`) menggunakan kata sandi 1 karakter (`1`):
   ```http
   POST /signup HTTP/1.1
   Host: localhost:4000
   Content-Type: application/x-www-form-urlencoded

   userName=farhantest&firstName=Farhan&lastName=Hidayah&password=1&verify=1
   ```
2. Server menerima pendaftaran akun tersebut tanpa menolak kata sandi yang terlalu lemah dan langsung mengautentikasi pengguna ke Dashboard.
3. Pada endpoint `POST /login`, percobaan autentikasi gagal dapat dilakukan berulang kali tanpa pembatasan laju (*rate limiting*) maupun penguncian akun sementara.

**Proof of Concept (PoC):**
![PoC 4 - Weak Password & No Rate Limit](assets/poc-4.png)

### 3. Impact & Remediation
* **Impact:** Akun pengguna sangat rentan diambil alih melalui serangan *brute-force* maupun *credential stuffing* otomatis karena kombinasi kata sandi yang lemah dan tidak adanya pembatasan percobaan masuk.
* **Remediation (Diff Before/After pada `app/routes/session.js`):**
  ```diff
  + const rateLimit = require("express-rate-limit");
  + const loginLimiter = rateLimit({
  +     windowMs: 15 * 60 * 1000,
  +     max: 5,
  +     message: "Terlalu banyak percobaan login gagal. Silakan coba lagi dalam 15 menit."
  + });

  - if (!password) {
  + const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[\W_]).{8,}$/;
  + if (!password || !strongPasswordRegex.test(password)) {
        errors.passwordError = "Password minimal 8 karakter dan wajib mengandung huruf besar, kecil, angka, serta simbol.";
    }
  ```
