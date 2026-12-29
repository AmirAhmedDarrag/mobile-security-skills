---
name: mobile-security-fix
description: Fix security problems in a mobile app's code safely - Flutter, native Android, native iOS and React Native. Works from a mobile-security-report.md produced by mobile-security-audit, or from a problem the user describes. Removes hardcoded secrets, moves tokens to secure storage, blocks cleartext traffic, repairs TLS validation and SSL pinning, protects signing keys, enables obfuscation, adds Play Integrity or App Attest, root and jailbreak checks, safe biometrics, and locks down deep links, exported components, WebViews, backups and logs. Use it whenever someone wants mobile security issues solved, hardened or implemented, such as "fix the findings", "add SSL pinning", "store the token securely" or "stop people decompiling my app".
license: MIT
---

# Mobile security fix

Turn security findings into small, verified changes that do not break the app or lock out its users.

Security fixes can do real damage: a wrong pin takes the app offline for everyone until they update, a storage change logs users out, a lost keystore can block future releases. So the work is ordered, done in small steps and checked after each one, and the risky steps wait for the owner.

## 1. Establish what to fix

- If `mobile-security-report.md` exists, use its FAIL findings and IDs. Open each cited line first, since the code may have changed.
- If there is no report and the request is broad ("fix my app's security"), run the `mobile-security-audit` skill first. If it is not installed, do a focused review of the areas the user named and say the coverage was limited.
- If the user asked for one specific thing, do that. Mention other serious problems you notice, without fixing them uninvited.

NEEDS VERIFICATION items are questions, not bugs. Collect them for the owner. `mobile-security-backend-report.md`, if present, lists the server work that some fixes wait for.

## 2. Check the starting point

Look at `git status`. If the user has uncommitted work, leave it alone and tell them, so your changes stay reviewable. Run the project's own analysis, tests and build once before editing: without a baseline you cannot tell whether a later failure is yours. Commit only if the user asked for commits.

## 3. Split the work

**Safe to do directly**, once the user has asked for fixes:

- Restoring TLS validation, removing cleartext URLs that have an HTTPS equivalent
- Guarding or removing sensitive logs
- Backup rules, `exported="false"` on components nothing external uses, WebView settings
- `FLAG_SECURE` or a cover view on sensitive screens
- `.gitignore` entries, R8 and obfuscation flags
- Input validation for deep links

**Ask the owner first**, because a wrong guess here is expensive or needs facts you do not have:

| Change | What to ask or state |
|---|---|
| SSL pinning | The certificate or key to pin, a **real backup**, who rotates certificates, and how the app recovers. Never invent or copy example pins. |
| Token storage migration | Whether users may be logged out once, or old values must be migrated |
| Keystore, signing, production config files | Exactly what will change. Never generate a replacement for a release keystore. |
| Login, refresh or logout behaviour | The backend contract |
| New SDK (attestation, runtime protection) | Cost, licence, data sent to the vendor, minimum OS versions |
| Blocking rooted, jailbroken or emulated devices | What happens to legitimate users on them |
| Rewriting Git history | It affects everyone with a clone. Rotate the secret first; that is what actually fixes it. |
| Removing a permission or feature | Confirm that nothing uses it |

Put these into one short list with your recommendation for each, rather than interrupting repeatedly. Continue with the safe group while waiting.

## 4. Fix in this order

1. Exposed secrets, disabled TLS validation, exposed signing material
2. Authorization and other server rules (backend code, or a written request for its team)
3. Token and data storage, cleartext, logs, backups
4. Entry points: deep links, exported components, WebViews
5. Sessions and biometrics
6. Obfuscation, attestation, pinning, runtime checks

The first groups close real holes. The last group raises attacker effort, and it adds little while the first ones are open.

Read the recipes for the relevant part only:

- [references/secrets-and-server.md](references/secrets-and-server.md): leaked secrets, Git history, backend rules, attestation on the server
- [references/common.md](references/common.md): sessions, logout, cryptography, permissions, dependencies
- [references/flutter.md](references/flutter.md)
- [references/android.md](references/android.md): also for the `android/` folder of Flutter and React Native
- [references/ios.md](references/ios.md): also for the `ios/` folder
- [references/react-native.md](references/react-native.md)

Recipes show the shape of a fix. Adapt them to the project's architecture, naming and installed versions. Check a package's current documentation before adding it or using its API, because these APIs change between major versions.

Fix the cause in one place where possible. One storage wrapper used everywhere is better than ten edited call sites.

## 5. Verify each group

- Rerun the same analysis, tests and build as the baseline. Include a **release** build when you changed R8, signing, network configuration or obfuscation, since those problems do not appear in debug.
- Confirm that the finding is really gone: reread the code path, and rerun the audit skill's scanner if installed.
- Exercise the behaviour when you can. For storage: log in, restart, log out. For TLS: a request to a host with an invalid certificate (such as `https://self-signed.badssl.com/`) must fail.
- Do not contact the app's live backend or use a credential found in the code, even for a quick check, unless the owner agrees. Whether their server supports HTTPS is a question for them.
- If a check cannot run here (no device, no signing key, no backend), write that down. Do not describe a fix as tested when it only compiled.

If a fix breaks something, find out why. Do not turn the protection back off to make a test pass.

## 6. Report

Update `mobile-security-report.md` if it exists: change the finding's status to `FIXED` with the new `file:line` and how it was verified, or `PARTIAL` or `BLOCKED` with the reason. Keep IDs unchanged and the report in English, whatever language the conversation is in.

Keep `mobile-security-backend-report.md` in step. If a fix needs something new from the server, add an item with the next `BE-` number in the file's existing format, and create the file if it does not exist. Mark an item done only if you changed the backend and tested it, or the owner confirms it.

Code comments you add are in English too, unless the project's own comments are not.

Then tell the user:

1. What was fixed, and how each was checked
2. **What only they can do**: rotate exposed keys, restrict keys in a console, change the backend, supply pins, back up the keystore
3. What the backend team must do, with a link to their report
4. What is still open, and anything that will behave differently for users

A leaked secret stays FAIL or BLOCKED until the owner confirms it was rotated. Removing it from the code is half the fix.

Never print a full secret, in chat, in the report or in a commit message.
