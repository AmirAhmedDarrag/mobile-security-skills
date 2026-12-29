# Android

## Start here

`src/main/AndroidManifest.xml`, `res/xml/` (network and backup rules), `build.gradle(.kts)`, `gradle.properties`, `proguard-rules.pro`, and the classes that own the HTTP client, storage and WebViews.

Separate source sets: `src/debug` and `src/androidTest` do not ship. Library manifests are merged into the final one, so if a build exists, look at `app/build/outputs/logs/manifest-merger-*-report.txt`.

## Details that are easy to get wrong

**NET-1/NET-4 defaults depend on `targetSdk`.** Cleartext is blocked by default from 28. User CAs are not trusted by default from 24. Below those, the insecure behaviour is the default. `<debug-overrides>` applies only to debuggable builds, so user CAs there are fine.

**NET-3:** A `pin-set` with `expiration` stops pinning after that date. Read the date. Look for at least two different pins.

**DATA-1:** `androidx.security:security-crypto` (`EncryptedSharedPreferences`) has deprecated APIs; Google points to platform APIs and direct Android Keystore use. Existing use is not a vulnerability. Note it as maintenance.

**DATA-4:** Android 11 and lower read `fullBackupContent`; Android 12+ with targetSdk 31+ reads `dataExtractionRules`. An app supporting both needs both. A missing `<cloud-backup>` or `<device-transfer>` section means that mode is fully enabled.

**PLAT-3:** From targetSdk 31, components with an intent filter must set `android:exported`. For each exported one, read what it does with the `Intent`. Check `PendingIntent` flags (`FLAG_IMMUTABLE`), and nested intents taken from extras and launched. For providers, check path traversal in `openFile` and `grantUriPermissions`.

**PLAT-4:** `setAllowFileAccess` defaults to true on API 29 and lower and false from 30. `addJavascriptInterface` exposes the object to every frame, and the app cannot verify which origin is calling.

**AUTH-3:** `BiometricPrompt.authenticate(promptInfo)` without a `CryptoObject` is the boolean form. The key should be created with `setUserAuthenticationRequired(true)`.

**REV-3:** `WebView.setWebContentsDebuggingEnabled(true)` must be limited to debug.
