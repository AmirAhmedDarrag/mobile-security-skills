# Checks catalog

Every audit covers all of these. Severity is a starting point; adjust it to the app.

Contents: [1 Server](#1-server) · [2 Secrets](#2-secrets) · [3 Data on the device](#3-data-on-the-device) · [4 Network](#4-network) · [5 Signing and tampering](#5-signing-and-tampering) · [6 Reverse engineering](#6-reverse-engineering) · [7 Runtime environment](#7-runtime-environment) · [8 Login and session](#8-login-and-session) · [9 Entry points](#9-entry-points) · [10 Dependencies and updates](#10-dependencies-and-updates)

## 1. Server

Usually NEEDS VERIFICATION without backend code. These matter most, so always turn them into concrete questions that name the app's real endpoints.

**SRV-1 Object-level access control (IDOR)** · Critical · MASVS-AUTH-1
- Where to look: requests carrying an ID (`/orders/{id}`, `?user_id=`). In backend code, check that each query is limited to the authenticated user.
- FAIL: the backend loads a record by ID without checking its owner.
- Client hint: the app sends its own `user_id` along with a token. The server should take identity from the token.
- How to verify: with two test accounts, request A's record using B's token. Expect 403 or 404.

**SRV-2 Rules enforced only in the app** · High · MASVS-AUTH-1
- Where to look: price, discount, balance, role, subscription and quota logic.
- FAIL: the app computes a final amount or a role and the server accepts it, or a paid feature is unlocked only by a local flag.
- Not a problem: computing a total for display when the server computes it again.

**SRV-3 Rate limiting on login and OTP** · High · MASVS-AUTH-1
- Where to look: login, OTP send and verify, password reset and coupon endpoints.
- FAIL: no limit per account and per IP, or OTP attempts are unlimited. A resend timer in the app is not a limit.

## 2. Secrets

**SEC-1 Secrets shipped in the app** · Critical · MASVS-STORAGE-1
- Where to look: source, `assets/`, `.env`, JSON config, `strings.xml`, `BuildConfig` fields, `Info.plist`, `--dart-define` values.
- FAIL: any value that grants server-side privilege, such as payment secret keys, cloud access keys, service account JSON, SMTP passwords, FCM server keys, AI provider keys or signing keys.
- `.env` bundled as an asset, `--dart-define` and `react-native-config` all end up readable in the app. Obfuscation does not hide strings.
- Not secrets: Stripe `pk_` keys, Firebase client config, OAuth client IDs for mobile, public keys. Judge those under SEC-2.
- If the value is a test key (the scanner sets `key_type` for the formats it knows), lower the severity, but check that the production build does not load a real one the same way.

**SEC-2 Unrestricted public keys** · Medium · MASVS-STORAGE-1
- Where to look: `AIza...` keys (Maps, Firebase), Mapbox tokens, Firebase security rules files.
- These keys must be in the app, so the protection is restriction by package name and SHA certificate or by bundle ID, limited to the needed APIs, with quotas.
- Restrictions live in the provider's console: NEEDS VERIFICATION. Open Firebase rules (`allow read, write: if true`) are a FAIL and High or Critical.

**SEC-3 Secrets in Git history** · High · MASVS-STORAGE-1
- Where to look: scanner leads with a `commit` field. They cover secrets removed from tracked files and sensitive files that were deleted. Without Python: `git log --all --full-history --oneline -- '*.env' '*.env.*' '*.jks' '*.keystore' '*.p12' '*.pfx' '*.p8' '*key.properties' '*keystore.properties' '*service*account*.json'`
- Do not run `git show` or `git log -p` on a hit: that prints the secret. Judge it from the masked prefix, path, note and commit date (`git show -s --format=%cs <commit>`).
- FAIL: a secret in a live format (`sk_live_`, a private key, a cloud access key), or one the project clearly used, was committed at any time, even if deleted since.
- NEEDS VERIFICATION: the repository cannot show whether the value is real or still active. The owner checks it in the provider's console. Never try the key.
- Not a FAIL: leads with `key_type` "documentation sample". For "provider test key", report Low at most and recommend rotating it.
- A path in `test/` or a name such as "fake" does not prove that a key is harmless. Neither does age: a deleted key works until it is revoked.
- Never PASS when `notes` contains "history incomplete" or says that history was not checked. Use NEEDS VERIFICATION and give the reason, such as a shallow clone. Secrets added only while resolving a merge are not covered.

## 3. Data on the device

**DATA-1 Tokens or personal data in plain storage** · High · MASVS-STORAGE-1
- Where to look: SharedPreferences, UserDefaults, AsyncStorage, Hive, SQLite, files.
- FAIL: access or refresh tokens, national IDs, health or payment data stored unencrypted. Expected: Keychain on iOS, or encryption with an Android Keystore key.
- Not a problem: theme, locale, onboarding flags.

**DATA-2 Password stored on the device** · High · MASVS-STORAGE-1
- FAIL: the user's password is saved anywhere, including secure storage for "remember me". Store a revocable refresh token instead.

**DATA-3 Sensitive data in logs** · Medium · MASVS-STORAGE-2
- Where to look: `print`, `debugPrint`, `Log.*`, `NSLog`, `console.log`, HTTP logging interceptors, crash reporter breadcrumbs.
- FAIL: tokens, OTPs, headers, bodies or personal data are logged in release builds. In Flutter, `print` and `debugPrint` both still run in release.
- PASS: the call is inside a debug-only guard.

**DATA-4 Backups** · Medium · MASVS-STORAGE-2
- Where to look: `allowBackup`, `fullBackupContent`, `dataExtractionRules`; on iOS, the Keychain accessibility class and files in Documents.
- FAIL: sensitive files are included in backup or device transfer. `allowBackup` defaults to true. On Android 12+, some manufacturers still allow device-to-device transfer with `allowBackup="false"`, so sensitive apps also need `dataExtractionRules`.

**DATA-5 Screenshots and the app switcher** · Low · MASVS-PLATFORM-3
- FAIL: screens with card data, OTPs, balances or documents have no `FLAG_SECURE` on Android or no cover view on iOS when going inactive. N/A if there are no such screens.

**DATA-6 Weak or home-made cryptography** · High · MASVS-CRYPTO-1, MASVS-CRYPTO-2
- FAIL: a hardcoded key or IV, ECB mode, DES or RC4, MD5 or SHA-1 for security purposes, or a non-secure random generator for tokens or keys.
- Not a problem: MD5 as a cache key or file checksum. Base64 is encoding, not encryption.

## 4. Network

**NET-1 Cleartext traffic** · High · MASVS-NETWORK-1
- Where to look: `http://` URLs, `usesCleartextTraffic`, `network_security_config`, `NSAllowsArbitraryLoads`.
- FAIL: a release build can send app data over HTTP. Not a problem: localhost, or debug-only configuration.

**NET-2 Certificate validation disabled** · Critical when it reaches release, otherwise Low · MASVS-NETWORK-1
- Where to look: `badCertificateCallback` returning true, empty `checkServerTrusted`, a `HostnameVerifier` returning true, `handler.proceed()` in `onReceivedSslError`, accepting any `serverTrust`.
- FAIL: anyone on the same network can read and change traffic. Check that a debug guard really excludes release.

**NET-3 Certificate pinning** · Low, or Medium for money and sensitive data · MASVS-NETWORK-2
- Missing pinning is a hardening gap, not a vulnerability, and Apple advises pinning only when necessary. Report it with its trade-off.
- FAIL at Medium or higher: pinning exists but is broken: a single pin without a backup, an expired `pin-set`, or a check that never runs (see the Flutter file).
- An app that ignores the system proxy is not protected. Attackers redirect traffic at the network level or patch the app.

**NET-4 User-installed CAs trusted in release** · High · MASVS-NETWORK-1
- Where to look: `<certificates src="user">` outside `<debug-overrides>`.

## 5. Signing and tampering

**SIGN-1 Keystore or signing passwords exposed** · Critical · MASVS-RESILIENCE-2
- Where to look: `*.jks`, `*.keystore`, `*.p12`, `key.properties` tracked by Git; literal passwords in Gradle files or CI.
- FAIL: tracked by Git now or before. With both the file and the password, others can sign updates as the owner.
- Ask the owner whether Play App Signing is on and whether an offline backup exists.

**SIGN-2 Release signed with the debug key** · High · MASVS-RESILIENCE-2
- FAIL: the release build type uses `signingConfigs.debug`. New Flutter projects do this by default until changed.

**SIGN-3 App and device attestation** · Low, or Medium for money, rewards and abuse-prone apps · MASVS-RESILIENCE-2
- Expected: Play Integrity on Android and App Attest on iOS, with the verdict **validated on the server** and tied to the request.
- FAIL: the app decides on the verdict by itself. If the call exists but the backend is not visible: NEEDS VERIFICATION.

**SIGN-4 Runtime signature check** · Low · MASVS-RESILIENCE-2
- An optional extra layer that a repackager can remove. Never count it as a replacement for SIGN-3.

## 6. Reverse engineering

**REV-1 Shrinking and obfuscation of native code** · Low · MASVS-RESILIENCE-3
- FAIL: R8 is off for release, or a rule such as `-keep class ** { *; }` cancels it. Flutter enables R8 for release by default, so there only an explicit `false` or `--no-shrink` counts.

**REV-2 Obfuscation of Dart or JavaScript** · Low · MASVS-RESILIENCE-3
- Where to look: release commands in CI, Makefiles, scripts and READMEs. Flutter needs `--obfuscate --split-debug-info`. If no release command is recorded, NEEDS VERIFICATION.

**REV-3 Debuggable release** · High · MASVS-RESILIENCE-4
- FAIL: `android:debuggable="true"` in the main manifest, `debuggable true` in the release build type, `get-task-allow` true in release entitlements, WebView debugging enabled in release, or hidden debug menus reachable by users.

## 7. Runtime environment

**RUN-1 Root, jailbreak, hooking and emulator detection** · Low, or Medium for money and sensitive data · MASVS-RESILIENCE-1, MASVS-RESILIENCE-4
- Missing detection is a hardening gap. N/A is acceptable for simple content apps.

**RUN-2 Response to detected risk** · Low · MASVS-RESILIENCE-1
- FAIL: detection exists but nothing happens, or it only shows a dismissible dialog.
- Preferred: report the signal to the server and block sensitive actions. Closing the app for everyone on a modified device also hits legitimate users. N/A if RUN-1 is absent.

## 8. Login and session

**AUTH-1 Token lifetime and refresh** · High · MASVS-AUTH-1
- Expected: a short-lived access token, plus a refresh token that is rotated and revocable.
- FAIL from client code: no refresh path and a token that is used forever. Lifetimes are set by the server: otherwise NEEDS VERIFICATION.

**AUTH-2 Logout** · Medium · MASVS-AUTH-1
- FAIL: logout does not clear tokens and cached user data, or never tells the server to revoke the session and push token.

**AUTH-3 Biometrics as a boolean** · Medium · MASVS-AUTH-2, MASVS-AUTH-3
- FAIL: a `true` from the biometric prompt alone unlocks sensitive data, since hooking can force it. Expected: biometrics unlock a Keystore or Keychain key that decrypts a secret.
- Acceptable: a convenience lock when the server still authorizes sensitive actions. State that reasoning.

## 9. Entry points

**PLAT-1 Unvalidated deep link input** · High · MASVS-PLATFORM-1, MASVS-CODE-4
- FAIL: link parameters choose a URL to load, trigger an action without confirmation, or reach a protected screen without a login check.

**PLAT-2 Unverified links** · Medium · MASVS-PLATFORM-1
- FAIL: password reset, magic login or OAuth redirects use a custom scheme (`myapp://`), which another app can claim. Expected: App Links with `autoVerify` and Universal Links, plus PKCE for OAuth.

**PLAT-3 Exported Android components** · High · MASVS-PLATFORM-1
- FAIL: an exported activity, service, receiver or provider performs something sensitive without a permission or caller check.
- Not a problem: the launcher activity. It must be exported.

**PLAT-4 WebView** · High · MASVS-PLATFORM-2
- FAIL: untrusted or user-controlled URLs load in a WebView with JavaScript plus a native bridge, file access is enabled, or tokens are injected into arbitrary pages. Expected: an HTTPS host allowlist and the smallest possible bridge.

**PLAT-5 Excess permissions** · Low · MASVS-PLATFORM-1
- FAIL: a permission has no feature using it. Check the merged manifest if available, since plugins add their own.

## 10. Dependencies and updates

**DEP-1 Vulnerable or abandoned dependencies** · by advisory · MASVS-CODE-3
- Use the ecosystem's tools: `flutter pub outdated` and `dart pub get` advisories, `npm audit`, OSV-Scanner. They contact public services, so ask before running them if the project is confidential.
- FAIL: a known advisory affects the used version, there is no committed lock file, or dependencies come from an unpinned Git branch. Do not claim a CVE from memory; without a tool or source, use NEEDS VERIFICATION.

**DEP-2 Forced update** · Medium · MASVS-CODE-2
- FAIL: there is no way to stop a vulnerable released version. The minimum version must come from the server.
