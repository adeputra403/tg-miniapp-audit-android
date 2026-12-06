# Buildozer spec — TG MiniApp Audit (Android debug APK)
# Build di GitHub Actions: buildozer android debug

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

[buildozer]
log_level = 2
warn_on_root = 1

[app:android]
android.permissions = INTERNET
android.api = 33
android.minapi = 21
android.ndk = 25b
android.sdk = 33
android.accept_sdk_license = True
