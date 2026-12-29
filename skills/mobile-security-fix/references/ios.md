# iOS recipes

## App Transport Security (NET-1)

Remove `NSAllowsArbitraryLoads` from `Info.plist`. If one legacy host has no HTTPS, add an exception for that host only and record who will fix it. Use `NSAllowsLocalNetworking` for local development.

## TLS validation (NET-2)

Delete the `didReceive challenge` handler if it only accepts everything. If a handler must stay, call `completionHandler(.performDefaultHandling, nil)` for anything it does not specifically handle.

## Pinning (NET-3) - ask first

Apple's advice is to pin only when necessary, prefer CA public keys over server keys, and include more than one. In `Info.plist`, with real values from the owner:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSPinnedDomains</key>
    <dict>
        <key>API_HOST</key>
        <dict>
            <key>NSIncludesSubdomains</key>
            <true/>
            <key>NSPinnedCAIdentities</key>
            <array>
                <dict><key>SPKI-SHA256-BASE64</key><string>PRIMARY_CA_SPKI_HASH</string></dict>
                <dict><key>SPKI-SHA256-BASE64</key><string>BACKUP_CA_SPKI_HASH</string></dict>
            </array>
        </dict>
    </dict>
</dict>
```

`NSIncludesSubdomains` covers one level of subdomain. This applies to the URL Loading System, not to Flutter's Dart networking. The OpenSSL command in the Android file gives the hash.

## Keychain (DATA-1)

```swift
enum Keychain {
    static func save(_ data: Data, account: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Bundle.main.bundleIdentifier ?? "app",
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(attributes) { $1 } as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }
}
```

- Use `AfterFirstUnlockThisDeviceOnly` when background tasks need the token.
- Migrate from UserDefaults by writing, reading back, then removing the old value.
- Keychain items can survive an uninstall. Keep a "has launched" flag in UserDefaults and clear old tokens on a fresh install.

## Biometrics (AUTH-3)

Protect the item itself instead of trusting `evaluatePolicy`:

```swift
let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil)
```

Pass it as `kSecAttrAccessControl` (instead of `kSecAttrAccessible`) when adding the item. Reading it then triggers the prompt, and the system releases the data only on success. `.biometryCurrentSet` invalidates the item when fingerprints or faces change, so fall back to a full login.

## Sensitive screens (DATA-5)

Add a cover view in `sceneWillResignActive` and remove it in `sceneDidBecomeActive`, so the app switcher snapshot shows nothing. To react to recording or mirroring, observe the screen's capture state.

## Logs (DATA-3)

Use `Logger` with private interpolation (`\(value, privacy: .private)`), and never log tokens. Wrap `print` in `#if DEBUG`.

## Links (PLAT-1, PLAT-2)

Move login, reset and OAuth callbacks to Universal Links: add `applinks:host` to Associated Domains, and have the owner publish `/.well-known/apple-app-site-association`. Use `ASWebAuthenticationSession` with PKCE for OAuth. Validate with `URLComponents`: exact scheme, exact host, known path. Require confirmation before actions.

## WKWebView (PLAT-4)

Check the host in `decidePolicyFor navigationAction`. In `WKScriptMessageHandler`, check `message.frameInfo.isMainFrame` and `message.frameInfo.securityOrigin.host` before acting, and treat the body as untrusted. Set `isInspectable` only in debug.

## Attestation (SIGN-3) - ask first

Use `DCAppAttestService.shared`: check `isSupported`, call `generateKey`, then `attestKey` with the hash of a server challenge, and `generateAssertion` for sensitive requests. Validation belongs on the server; see `secrets-and-server.md`. Roll out gradually. Some devices and app extensions do not support it.

## Jailbreak checks (RUN-1)

File and URL-scheme checks are easy to bypass. Use them as one signal sent to the server, not as a gate.
