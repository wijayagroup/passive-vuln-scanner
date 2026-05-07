# Passive Vulnerability Scanner

Local fullstack web app untuk melakukan passive vulnerability scanning terhadap target yang Anda miliki atau punya izin tertulis untuk diuji.

Scanner ini terinspirasi dari kategori PortSwigger Web Security Academy dan melakukan pengecekan pasif seperti:

- Security headers: HSTS, CSP, X-Frame-Options, Referrer-Policy, dan lainnya
- Cookie flags: Secure, HttpOnly, SameSite
- TLS/certificate basics
- CORS misconfiguration
- Insecure forms dan mixed content
- Information disclosure indicators dan common exposed paths

Scanner tidak melakukan eksploitasi, brute-force, credential harvesting, destructive actions, atau fuzzing agresif.

## Struktur

```text
backend/   FastAPI scanner API
frontend/  React + Vite UI
```

## Jalankan lokal

### Backend

```bash
cd backend
poetry install
poetry run fastapi dev app/main.py --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
npm install
cp .env.example .env
npm run dev -- --host 0.0.0.0
```

Buka frontend di browser lokal Anda, paste URL target yang sah, lalu klik **Scan**.

## Validasi

```bash
cd backend
poetry run python -m compileall app

cd ../frontend
npm run lint
npm run build
```

## Catatan keamanan

Gunakan hanya untuk aset sendiri atau target yang Anda punya izin tertulis. Hasil scanner adalah indikasi awal dan harus diverifikasi manual sebelum dianggap sebagai vulnerability final.
