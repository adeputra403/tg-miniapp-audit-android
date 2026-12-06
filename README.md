# TG MiniApp Audit — Android

Aplikasi Android (Kivy) untuk memeriksa kelemahan Telegram Mini App.
Versi mobile dari alat CLI TG MiniApp Audit (`audit.py` dan
`validate_initdata.py`, Python stdlib-only).

## Fitur

- **Layar Audit**: masukkan URL Mini App → audit pasif (read-only) dengan
  hasil berwarna per severity (HIGH merah, MEDIUM oranye, LOW kuning,
  INFO abu-abu) + ringkasan jumlah temuan.
  Yang dicek: HTTPS, token bot / API key yang bocor di kode publik,
  pemakaian `initDataUnsafe`, security headers, mixed content, `eval()`
  dan `innerHTML` dari data pengguna, endpoint API yang terlihat, dan
  script pihak ketiga.
- **Layar InitData**: validasi hash initData secara lokal (HMAC-SHA256
  sesuai algoritme resmi Telegram) + buat sampel initData palsu untuk
  menguji backend sendiri. Tidak ada data yang dikirim ke server mana pun
  oleh fitur ini — semuanya lokal.

## Aturan pakai

Hanya audit Mini App **milikmu sendiri**, atau yang kamu punya **izin
tertulis** untuk mengujinya. Alat ini pasif: hanya membaca apa yang
disajikan publik oleh halaman itu, sama seperti browser pengunjung biasa.

## Build (GitHub Actions)

Workflow `.github/workflows/build-apk.yml` jalan di `ubuntu-22.04`:
install dependensi Buildozer → `buildozer android debug` → upload APK
sebagai artifact. Trigger manual dari tab **Actions** → **Build APK** →
**Run workflow**.

Build pertama mengunduh Android SDK/NDK dan mengompilasi Python — wajar
memakan waktu ~20-40 menit.

## Install di HP

1. Unduh file APK dari artifact workflow (atau dari rilis).
2. Buka file APK di HP → izinkan **"Install dari sumber tak dikenal"**
   (sideload) bila diminta.
3. Aplikasi butuh izin **Internet** saja.

## Build lokal (opsional)

Butuh Linux + JDK 17 + Android SDK/NDK. Lihat
[docs Buildozer](https://buildozer.readthedocs.io/) untuk dependensi
sistem, lalu:

```bash
cd android
buildozer android debug
# APK ada di android/bin/
```

## Lisensi

MIT — lihat `LICENSE`.
