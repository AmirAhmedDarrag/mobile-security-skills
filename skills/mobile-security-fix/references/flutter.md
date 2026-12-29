# Flutter recipes

Use the Android and iOS files too for anything inside `android/` and `ios/`.

## Token storage (DATA-1, DATA-2)

Use `flutter_secure_storage` behind one class, so the rest of the app never touches it:

```dart
class TokenStore {
  TokenStore(this._storage);
  final FlutterSecureStorage _storage;

  Future<void> save({required String access, required String refresh}) async {
    await _storage.write(key: 'access_token', value: access);
    await _storage.write(key: 'refresh_token', value: refresh);
  }

  Future<String?> get accessToken => _storage.read(key: 'access_token');
  Future<void> clear() => _storage.deleteAll();
}
```

- For iOS choose `KeychainAccessibility.first_unlock_this_device` if background work needs the token, otherwise `unlocked_this_device`. Both keep it off other devices.
- **Migrating:** on first start, read the old value from SharedPreferences, write it to secure storage, read it back to confirm, then remove the old key. Removing first loses the session if the write fails.
- **Upgrading the package:** version 11 cannot read data written by pre-v10 algorithms. Users must pass through a v10 release first. Check its changelog.
- On Android, exclude its data from backups (see the Android file). A restored value cannot be decrypted, so treat a read failure as "logged out" rather than crashing.
- Never store the password. Use the refresh token for "remember me".

## Restore TLS validation (NET-2)

Delete any `badCertificateCallback` that returns `true`, and any `HttpOverrides` that does so. For a local server with a self-signed certificate, trust that specific development CA in a debug-only entry point.

## Pinning (NET-3) - ask first

Two common approaches do not do what people expect:

- `badCertificateCallback` runs only for certificates that already failed validation, so a pin check there never sees a trusted but wrong certificate.
- dio's `validateCertificate` runs after the response, so the request and its token were already sent.

Reliable approach: trust **only** your chosen CA certificates for your API client. The connection fails during the handshake, before any data is sent.

```dart
Future<Dio> createPinnedDio(String baseUrl) async {
  final context = SecurityContext(withTrustedRoots: false);
  for (final asset in ['assets/certs/ca_primary.pem', 'assets/certs/ca_backup.pem']) {
    final bytes = await rootBundle.load(asset);
    context.setTrustedCertificatesBytes(bytes.buffer.asUint8List());
  }

  return Dio(BaseOptions(baseUrl: baseUrl))
    ..httpClientAdapter = IOHttpClientAdapter(
      createHttpClient: () => HttpClient(context: context),
    );
}
```

- Pin the CA that issues the server's certificate, plus the CA you would move to in an emergency. The server certificate itself changes often; pinning only that causes an outage at renewal.
- Get the certificates from the server's owner or the CA's website. If you read them from a live connection, have the owner confirm them.
- Use this client only for your own API. Third-party hosts use other CAs and would fail.
- Test both ways: the real API works, and a host signed by another CA is rejected.
- Agree on recovery before release: a renewal calendar, a working backup, and forced update.

This does not cover WebViews or native SDKs, and someone controlling their own device can still bypass it with hooking tools.

## Logs (DATA-3)

`print` and `debugPrint` both run in release. Guard with `kDebugMode`:

```dart
if (kDebugMode) {
  dio.interceptors.add(LogInterceptor(requestHeader: false, requestBody: true));
}
```

Even in debug, leave out the `Authorization` header. Adding the `avoid_print` lint stops new ones.

## Obfuscation (REV-2)

```bash
flutter build appbundle --release --obfuscate --split-debug-info=build/symbols/<version>
flutter build ipa --release --obfuscate --split-debug-info=build/symbols/<version>
```

- Put it in the CI or release script, not only the README, so it is used every time.
- Archive the symbols folder for each release, outside Git. Without it, crash reports are unreadable: `flutter symbolize -i trace.txt -d app.android-arm64.symbols`. Upload to the crash service if it supports this.
- Look for code relying on `runtimeType.toString()`, which changes under obfuscation.
- It only renames symbols. Strings and assets stay readable.

## Biometrics (AUTH-3)

`local_auth` returns a boolean, which hooking can force to `true`. For sensitive data, keep the secret itself behind biometrics, such as the biometric options in `flutter_secure_storage` or a small platform channel using the native recipes. If biometrics is only a convenience lock, keep `local_auth` and make the server require extra authentication for sensitive actions.

## Sensitive screens (DATA-5)

Set `FLAG_SECURE` through a platform channel or a maintained package while a sensitive screen is visible, and clear it on leaving. On iOS, cover the app when `AppLifecycleState` becomes `inactive`.

## Deep links (PLAT-1)

Validate in the router, before any navigation:

```dart
const allowedHosts = {'example.com', 'www.example.com'};

bool isTrustedLink(Uri uri) =>
    uri.scheme == 'https' && allowedHosts.contains(uri.host) && uri.userInfo.isEmpty;
```

Then allow only known paths, parse IDs strictly, keep the login check in the route guard, and ask for confirmation before any action that changes data. Never compare with `contains` or `startsWith` on the whole URL: `https://example.com.evil.net` passes those.

## WebView (PLAT-4)

With `webview_flutter`, enable JavaScript only when the page needs it, and use `NavigationDelegate.onNavigationRequest` with the same exact-host check to prevent others. Treat every `JavaScriptChannel` message as untrusted input.

## Runtime checks (RUN-1, RUN-2) - ask first

`freerasp` detects root, jailbreak, hooking, repackaging and untrusted installs. Tell the owner before adding it: it is freemium, sends security reports to the vendor, wants a contact email, and sets minimum versions for iOS, Gradle, Kotlin and compile SDK. Its configuration needs the real release certificate hash, which with Play App Signing is Google's certificate, not the upload key.

Get setup code from https://docs.talsec.app/freerasp/freerasp/integration/flutter.md. Begin with reporting only, look at how many real users are affected, then restrict sensitive actions.
