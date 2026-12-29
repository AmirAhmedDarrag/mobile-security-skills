# iOS

## Start here

`Info.plist`, `*.entitlements`, the Xcode build configurations, `Podfile` or `Package.resolved`, and the classes that own networking, the Keychain, `AppDelegate`/`SceneDelegate` and WebViews.

## Details that are easy to get wrong

**NET-1:** `NSAllowsArbitraryLoads` turns off App Transport Security for the whole app. Per-domain exceptions are narrower: check which domains and why. `NSAllowsLocalNetworking` is fine.

**NET-2:** In `urlSession(_:didReceive:completionHandler:)`, passing `URLCredential(trust:)` without evaluating the trust first accepts any certificate.

**NET-3:** `NSPinnedDomains` covers URL Loading System traffic. Check for more than one public key. `NSIncludesSubdomains` covers one level only.

**DATA-1:** UserDefaults is a plain plist and is included in backups. In Keychain calls, read `kSecAttrAccessible`: `Always` variants are deprecated and weak, `WhenUnlockedThisDeviceOnly` stays on the device. Keychain items can survive uninstalling the app, so check that a fresh install clears old sessions.

**DATA-5:** iOS cannot block screenshots with a single flag. Look for a cover view when the scene resigns active, since the app switcher saves a snapshot.

**AUTH-3:** `LAContext.evaluatePolicy` returns a boolean. The stronger form is a Keychain item protected by `SecAccessControl` with `.biometryCurrentSet`.

**SIGN-3:** App Attest lives in `DCAppAttestService`. The attestation and every assertion must be verified by the server, using a one-time challenge.

**PLAT-2:** Custom schemes are in `CFBundleURLTypes`. Universal Links need the `applinks:` entry in Associated Domains and a file on the website. Validate the whole URL either way.

**PLAT-5:** Each `NS*UsageDescription` should match a real feature.

**REV-1:** Swift and Objective-C have no built-in renaming obfuscation. Do not report its absence as a vulnerability. Check that symbols are stripped in Release.
