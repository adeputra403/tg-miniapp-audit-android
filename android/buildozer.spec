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
version = 1.0.0
requirements = python3,kivy==2.3.0
orientation = portrait
fullscreen = 0
android.permissions = INTERNET
android.api = 33
android.minapi = 21
android.ndk = 25b
android.sdk = 33
android.accept_sdk_license = True

[buildozer]
log_level = 2
warn_on_root = 1
