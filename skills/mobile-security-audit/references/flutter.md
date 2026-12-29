# Flutter

Also read the Android and iOS files for the `android/` and `ios/` folders.

## Start here

`pubspec.yaml` (dependencies and bundled assets), `lib/main*.dart`, the HTTP client setup (search `Dio(`, `HttpClient(`, `http.Client`), the storage wrapper, the router, and CI or release scripts.

## Details that are easy to get wrong

**NET-2/NET-3: `badCertificateCallback` is not a pinning hook.** Dart calls it only when a certificate *fails* normal validation. A fingerprint comparison placed there never runs for a certificate the device already trusts, so the app looks pinned and is not. If it returns `true`, validation is off entirely.

**NET-3: dio's `validateCertificate` runs too late for secrets.** `IOHttpClientAdapter` calls it after the response arrives, so the request, including its token and body, has already been sent to the other side. Report it as partial protection.

**NET-1: Android and iOS network policy may not cover Dart traffic.** Flutter documents that platform network policy applies to platform-owned sockets, not to sockets owned by Dart. So `network_security_config` pins and ATS settings do not prove anything about `dart:io` requests. They do cover WebViews, native SDKs, and `cronet_http` or `cupertino_http`. Check the URLs used in Dart directly.

**SEC-1: these all ship readable values.** `.env` listed under `assets:`, `String.fromEnvironment` with `--dart-define`, `envied` (obfuscation only), and JSON in `assets/`.

**DATA-1: `flutter_secure_storage`.** Look at the options and the version. Version 11 removed `encryptedSharedPreferences`; data written before v10 needs a v10 release first, or it becomes unreadable. Without backup exclusions, restored Android data can fail with `InvalidKeyException`.

**DATA-3:** `print` and `debugPrint` run in release. Check `LogInterceptor` and `PrettyDioLogger` are added only under `kDebugMode`.

**REV-1:** Flutter turns on R8 for Android release builds by default.

**REV-2:** Obfuscation renames symbols only. It does not encrypt strings or assets. Supported for release builds on mobile, not for web.

**SIGN-2:** The project template signs release with the debug key until someone changes `android/app/build.gradle(.kts)`.

**AUTH-3:** `local_auth` returns only a boolean. Check what that boolean unlocks.
