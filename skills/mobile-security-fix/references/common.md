# Recipes shared by all platforms

## Session lifetime (AUTH-1)

Put refresh in one place, usually the HTTP client's interceptor:

1. On a 401, refresh once and retry the original request once.
2. If several requests fail together, they wait for the **same** refresh. With rotating refresh tokens, parallel refreshes look like token theft and end the session.
3. If the refresh is rejected (400, 401 or 403), clear the session and go to login. If the network failed, keep the session and show an error.
4. Never send the refresh request through the same interceptor, which can loop forever.
5. Send tokens only to your own API host. An interceptor that adds `Authorization` to every URL leaks the token to third parties.

Token lifetimes and rotation are server settings; see `secrets-and-server.md`. Ask for the API contract before changing this.

## Logout (AUTH-2)

In this order:

1. Ask the server to revoke the refresh token and unregister the push token. Do not let a network failure block the rest.
2. Clear the tokens from secure storage.
3. Clear cached user data: local database, HTTP cache, image cache, WebView cookies and storage, in-memory state.
4. Reset navigation so that Back cannot return to a protected screen.

Run the same local cleanup when the server ends the session, and before another user signs in on the device.

## Cryptography (DATA-6)

First ask whether the app needs its own cryptography. For tokens, use the platform's secure storage. For traffic, use TLS.

If data really must be encrypted locally:

- AES-GCM with a random key kept in the Keystore or Keychain, and a new random nonce for every encryption. Never reuse a nonce with the same key.
- SHA-256 or better for integrity. Passwords are hashed on the server with Argon2id, scrypt or bcrypt, not in the app.
- Secure generators only: `Random.secure()` in Dart, `SecureRandom` on the JVM, `SecRandomCopyBytes` or CryptoKit on Apple platforms, and `expo-crypto` or a `getRandomValues` polyfill in React Native.

Changing the algorithm makes existing data unreadable. Decrypt with the old method once, write with the new one, then delete the old data. Ask the owner before doing this. If the server also uses the old scheme, both sides must change together.

## Permissions (PLAT-5) - ask first

For each unused permission, find where it comes from: the app's own manifest or a plugin. Remove it from the app's manifest, or use `tools:node="remove"` for one added by a library, then test that library's feature. On iOS, delete the unused `NS*UsageDescription`. Prefer options that need no permission, such as the system photo picker.

## Dependencies (DEP-1)

- Update vulnerable packages first, one at a time, and test after each. Read the changelog for major versions.
- Commit the lock file for apps.
- Pin Git dependencies to a commit hash rather than a branch.
- For an abandoned package with no fix, suggest a maintained alternative and let the owner choose.
- Suggest automatic updates (Dependabot or Renovate) and a scanner such as OSV-Scanner in CI.
