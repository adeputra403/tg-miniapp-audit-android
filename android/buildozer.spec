# Buildozer spec — TG MiniApp Audit (Android debug APK)
# Build di GitHub Actions: buildozer android debug
#
# PENTING: semua opsi android.* HARUS di section [app].
# Buildozer 1.5.0 tidak mengenal section [app:android] — opsi di sana
# diabaikan diam-diam (terbukti di CI run 1 & 2: NDK default r28c
# terunduh padahal spec minta 25b, dan android.accept_sdk_license
# tidak pernah aktif sehingga lisensi SDK ditolak).

[app]
title = TG MiniApp Audit
package.name = tgminiaudit
package.domain = org.kyrito
source.dir = .
source.include_exts = py
version = 1.0.1
requirements = python3,kivy==2.3.0,certifi
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
android.api = 33
android.minapi = 21
android.ndk = 25b
android.sdk = 33
android.accept_sdk_license = True
# Pin p4a ke rilis 2024.01.21 (Python 3.11.5 + Kivy 2.3.0): p4a master
# membangun Python 3.14.2, sementara resep Kivy-nya membatasi Cython
# ke <=3.0.12 — Cython itu menghasilkan kode C yang memanggil
# _PyLong_AsByteArray dengan 5 argumen, padahal header Python 3.14
# mendeklarasikannya dengan 6 argumen, sehingga kompilasi Kivy gagal.
# Kombinasi 2024.01.21 adalah stack standar yang sudah terbukti jalan.
p4a.branch = v2024.01.21

[buildozer]
log_level = 2
warn_on_root = 1
