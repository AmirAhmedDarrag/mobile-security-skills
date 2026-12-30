# Mobile Security Skills

Two skills that teach an AI coding agent to **find** security problems in a mobile app and **fix** them safely. They work with Flutter, native Android, native iOS and React Native.

| Skill | What it does | Changes your code? |
|---|---|---|
| `mobile-security-audit` | Runs 35 checks and writes the reports below | No, it only writes the reports |
| `mobile-security-fix` | Fixes the reported problems in order of risk, tests after each group, and asks before anything that could lock out users | Yes |

## Reports

The audit writes up to two files in your project, always in English:

- **`mobile-security-report.md`** is the full report: every problem in every area, with its severity, `file:line` evidence, impact and fix, plus what passed and what could not be verified.
- **`mobile-security-backend-report.md`** is for your backend team: what the server must build, change or confirm, with the endpoints involved, a proposed API contract and how to test each item. If nothing is needed from the backend, the file is not created and the full report says so.

## Install

### Claude Code

```
/plugin marketplace add AmirAhmedDarrag/mobile-security-skills
/plugin install mobile-security@mobile-security-skills
```

### Other agents, or a single project

Copy the folders inside `skills/` to where your agent loads skills. For Claude Code, that is `.claude/skills/` in a project or `~/.claude/skills/` for all projects:

```bash
git clone https://github.com/AmirAhmedDarrag/mobile-security-skills
mkdir -p ~/.claude/skills && cp -R mobile-security-skills/skills/* ~/.claude/skills/
```

The skills are plain Markdown plus one Python script, so any agent that supports the `SKILL.md` format can read them. They have been tested with Claude Code only.

## Use

Open your app's project and ask in your own words:

> Check this app for security problems before I release it.

> Fix the problems in the report.

The agent picks the right skill. In Claude Code you can also call them by name: `/mobile-security:mobile-security-audit` and `/mobile-security:mobile-security-fix`.

## What it covers

| Area | Examples |
|---|---|
| Server | Access to other users' data (IDOR), prices decided in the app, rate limits |
| Secrets | API keys in code, assets, `.env` or Git history |
| Data on the device | Token storage, passwords, logs, backups, screenshots, cryptography |
| Network | HTTP traffic, disabled TLS checks, SSL pinning, proxies |
| Signing and tampering | Keystores, debug signing, Play Integrity, App Attest |
| Reverse engineering | R8, Dart and JavaScript obfuscation, debuggable builds |
| Runtime | Root, jailbreak, hooking and emulators |
| Login | Token refresh, logout, biometrics |
| Entry points | Deep links, exported components, WebViews, permissions |
| Dependencies | Vulnerable packages, forced updates |

Each check is mapped to [OWASP MASVS](https://mas.owasp.org/MASVS/). The full list is in [checks.md](skills/mobile-security-audit/references/checks.md).

## Limits

- **This is a source code review, not a penetration test.** A clean report does not mean the app is secure.
- Without the backend's code, server problems are listed as questions to confirm, not as passed.
- The agent can miss problems or be wrong. Review its changes before you merge them.
- If a secret was exposed, you must revoke or rotate it yourself. Deleting it from the code is not enough.
- The reports describe open weaknesses, so do not commit them to a public repository.

## The scanner

The audit starts with [scan.py](skills/mobile-security-audit/scripts/scan.py), which gives the agent places to look. It needs Python 3.9 or later and nothing else, makes no network calls, does not change your project, and masks the secrets it recognizes. It also reads the Git history for secrets that were deleted later, and labels known test and sample keys instead of hiding them. A shallow or partial clone limits this, and the output says so. You can run it on its own:

```bash
python3 skills/mobile-security-audit/scripts/scan.py path/to/app
```

## Contributing

False positives, missed problems and new checks are welcome as issues or pull requests. Never include a real secret. Run the tests first:

```bash
python3 -m unittest discover tests
```

## License

[MIT](LICENSE)
