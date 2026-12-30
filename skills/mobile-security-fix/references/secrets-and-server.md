# Secrets and server-side rules

## A secret found in the app (SEC-1)

Do these in order:

1. **Rotate it.** Every released version contains it, so assume it is known. Only the owner can do this. Ask them to check the provider's usage logs too. If old app versions still need the key, plan the switch: ship the replacement, force an update (DEP-2), then revoke. For a key that can move money or read user data, recommend revoking now and accepting the breakage.
2. **Move the call to the backend.** The app calls your API with the user's session; the server holds the secret and calls the provider.

   ```
   before: app --(secret key)--> provider
   after:  app --(user token)--> your server --(secret key)--> provider
   ```

   The new endpoint needs authentication, input validation and a rate limit. Otherwise it becomes a free proxy to the paid service.
3. **Remove it from the app**, including assets, sample files and CI logs.

These do not fix it: `.env` files, `--dart-define`, native code, Base64, encryption with a key that is also in the app, or obfuscation. If there is no backend, say plainly that one is needed, even a single serverless function.

## Keys that must stay in the app (SEC-2)

Give the owner a checklist for the provider console:

- Android: restrict to the package name and SHA-1 of the **Play App Signing** certificate, not only the upload key
- iOS: restrict to the bundle ID
- Limit the key to the APIs actually used, set quotas and a billing alert, and use separate keys per platform and environment
- Firebase: security rules that require auth and check ownership, plus App Check

## Files committed to Git (SEC-3, SIGN-1)

Stop tracking the file without deleting the local copy:

```bash
git rm --cached path/to/file
```

Add matching `.gitignore` entries, and commit a `*.example` file with placeholders so teammates know what to create. Move CI copies to the CI system's secret store.

If the secret exists only in old commits, there is nothing to remove from the code: the fix is to rotate it.

Untracking a file does not clean history. Rotating is what protects the owner. Rewriting history with `git filter-repo` is optional, needs everyone to clone again, and requires explicit approval.

**Keystores need extra care.** With Play App Signing, a leaked upload key can be reset through Play Console. Without it, the owner should look into Play Console's options for key upgrade. Never delete or regenerate a release keystore. Ask the owner to keep an offline backup of the file and its passwords.

## Server rules (SRV-1, SRV-2, SRV-3)

If the backend is available, fix it there. Otherwise make sure each point is an item in `mobile-security-backend-report.md`, naming the real endpoints.

**Ownership.** Take identity from the verified token and put it in the query, so that forgetting a check is hard:

```sql
SELECT * FROM orders WHERE id = :id AND user_id = :authenticated_user_id
```

Return 404 when nothing matches. Add a test in which user B requests user A's record. Unguessable IDs help but do not replace this.

**Business rules.** The client sends intent (product ID, quantity, coupon code). The server looks up prices, checks the coupon and computes the total. Verify payments through the provider's signed webhook or API, not a success message from the app.

**Rate limits.** Limit by account and by IP. OTPs: short expiry, few attempts, single use, invalidated when a new one is sent. Give the same response whether or not the account exists.

**Sessions.** Short-lived access tokens; refresh tokens stored hashed, rotated on each use, with reuse of an old one revoking the whole family. Logout revokes on the server.

## Attestation on the server (SIGN-3)

The app only collects proof. The decision belongs to the server. Start in monitoring mode, look at real traffic, then enforce on sensitive actions first. A failed verdict should usually trigger an extra step, not a permanent block.

**Play Integrity, standard request**

1. The app prepares a `StandardIntegrityTokenProvider` early, using the Cloud project number.
2. For a sensitive request, it hashes the request content and passes it as `requestHash`, then sends the token with the request.
3. The server decodes the token through Google's `decodeIntegrityToken` API with a service account.
4. The server checks `requestPackageName`, recomputes and compares `requestHash`, checks that `timestampMillis` is recent, then reads `appRecognitionVerdict` (`PLAY_RECOGNIZED`), `deviceRecognitionVerdict` (`MEETS_DEVICE_INTEGRITY`) and `appLicensingVerdict`.

Docs: https://developer.android.com/google/play/integrity/standard

**App Attest**

1. The server issues a random one-time challenge.
2. The app generates a key with `DCAppAttestService`, attests it with the challenge hash, and sends the attestation and key ID.
3. The server validates the certificate chain to Apple's App Attest root, the nonce, the App ID hash, a counter of 0, the environment and the key ID, then stores the public key and receipt for that user and device.
4. For later sensitive requests, the app signs the request data. The server verifies the signature, the App ID hash, the challenge, and that the counter increased.

Use a maintained server library instead of writing the parser. Docs: https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server

## Forced update (DEP-2)

At startup, ask the server for the minimum supported version for this platform and show a blocking screen with a store link if the app is older. Also have the API reject unsupported versions with a specific error code the app understands, because a modified client can skip the screen. Decide what happens when the check itself fails: usually let the user continue.
