# Bug Bounty Report — OWASP NodeGoat (Cybersecurity Study Jam)

* **Nama Peserta:** Farhan Hidayah
* **Komunitas:** GDG on Campus Universitas Widyatama — Cybersecurity Track
* **Target Pengujian:** OWASP NodeGoat (`http://localhost:4000` - Local Environment)
* **Metodologi:** OWASP Top 10 (2021)

---

## Ringkasan Temuan

| No | Nama Kerentanan | Kategori OWASP Top 10 | Endpoint | Severity | Skor CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Missing Function Level Access Control | A01:2021 – Broken Access Control | `GET /benefits` | **High** | `7.5` |
| 2 | Stored XSS via Markdown Link Injection | A03:2021 – Injection | `POST /memos` | **High** | `7.1` |
| 3 | Regular Expression Denial of Service (ReDoS) | A04:2021 – Insecure Design | `POST /profile` | **Medium** | `6.5` |
| 4 | Weak Password Policy & Missing Rate Limiting | A07:2021 – Identification & Auth Failures | `POST /signup`, `POST /login` | **Medium** | `5.3` |

---

## Temuan 1: Missing Function Level Access Control pada Halaman Admin Benefits

### 1. Summary & Severity
* **Kategori OWASP:** A01:2021 – Broken Access Control
* **Endpoint Terdampak:** `GET /benefits`
* **Severity:** High
* **Skor CVSS v3.1:** `7.5` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)

### 2. Steps to Reproduce
1. Login ke aplikasi menggunakan akun pengguna standar (`user1` / `User1_123`) yang tidak memiliki hak akses administrator (`isAdmin: false`).
2. Perhatikan bilah menu navigasi samping; menu **Benefits** disembunyikan dari pengguna standar.
3. Akses langsung endpoint administrator melalui browser atau permintaan HTTP berikut:
   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<session_cookie_user1>
