#!/usr/bin/env python3
"""Find leads for a mobile security audit.

Reads source files and prints JSON. It makes no network calls, writes no files
and masks secrets. Its output is a list of places to look, not a list of bugs.

Usage: python3 scan.py <project-root> [--max-per-check N]
"""
import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

SKIP_DIRS = {
    ".git", ".dart_tool", ".gradle", ".idea", ".expo", ".symlinks", ".venv", "venv",
    "build", "Build", "DerivedData", "Pods", "Carthage", "node_modules", "vendor",
    "ephemeral", "dist", "coverage", "__pycache__",
}
SOURCE_EXT = {".dart", ".kt", ".java", ".swift", ".m", ".mm", ".js", ".jsx", ".ts", ".tsx"}
CONFIG_EXT = {
    ".json", ".xml", ".plist", ".yaml", ".yml", ".gradle", ".kts", ".properties", ".env",
    ".xcconfig", ".entitlements", ".pro", ".toml", ".sh", ".rb", ".cfg", ".ini", ".pem",
    ".md", ".html", ".rules", ".arb", ".strings",
}
KEYSTORE_EXT = {".jks", ".keystore", ".p12", ".pfx", ".p8", ".mobileprovision"}
MAX_BYTES = 2_000_000
JS = {".js", ".jsx", ".ts", ".tsx"}
JVM = {".kt", ".java"}
APPLE = {".swift", ".m", ".mm"}

# --- Secrets -----------------------------------------------------------------

SECRETS = [
    ("SEC-1", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("SEC-1", "private key", r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
    ("SEC-1", "Stripe secret key", r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}"),
    ("SEC-1", "GitHub token", r"\b(?:gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{30,})"),
    ("SEC-1", "Slack token", r"\bxox[abprs]-[0-9A-Za-z-]{10,}"),
    ("SEC-1", "AI provider key", r"\bsk-(?:ant-|proj-)?[0-9A-Za-z_-]{24,}"),
    ("SEC-1", "SendGrid key", r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}"),
    ("SEC-1", "FCM legacy server key", r"\bAAAA[0-9A-Za-z_-]{7}:[0-9A-Za-z_-]{100,}"),
    ("SEC-1", "hardcoded JWT", r"\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}"),
    ("SEC-2", "Google API key (public by design; check restrictions)", r"\bAIza[0-9A-Za-z_-]{35}"),
]
SECRETS = [(c, n, re.compile(p)) for c, n, p in SECRETS]

# name = "value" where the name sounds secret
SECRET_NAME = (
    r"[\w.-]*(?:secret|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|access[_-]?key|"
    r"auth[_-]?token|client[_-]?secret|encryption[_-]?key|credential)[\w.-]*"
)
ASSIGN_QUOTED = re.compile(
    rf"""(?i)["']?\b({SECRET_NAME})["']?\s*(?::\s*String\s*)?(?:=|:|=>)\s*(["'])([^"'\n]{{8,}})\2"""
)
ASSIGN_BARE = re.compile(rf"(?i)^\s*(?:export\s+)?({SECRET_NAME})\s*[=:]\s*([^\s\"'#]{{6,}})")
PLACEHOLDER = re.compile(
    r"(?i)(your|example|placeholder|change[_-]?me|replace|dummy|xxxx|<.*>|\$\{|\$\(|\{\{|"
    r"process\.env|getenv|todo|^\*+$|^null$|^true$|^false$)"
)
# Interface text and version numbers that sit next to words like "password".
TRANSLATION = re.compile(r"\.(?:arb|strings|xcstrings)$|(?:^|/)(?:l10n|i18n|locales?|translations?|lang|langs)/")
VERSION = re.compile(r"^[\^~<>=v ]*\d+(?:\.\d+)+[\w.+-]*$")
COMMENT = ("//", "*", "/*", "#", "<!--")
# A value made only of letters and separators is normally a name, label or route.
WORDY = re.compile(r"^[^\W\d_]+(?:[ _./:-]+[^\W\d_]+)*[.!?:]?$")

SENSITIVE = (
    r"(?:access_?token|refresh_?token|auth_?token|id_?token|bearer|jwt|\btoken\b|_token|Token\b|"
    r"passw(?:or)?d|\botp\b|\bpin_?code\b|cvv|card_?number|national_?id|\bssn\b|secret)"
)


def redact(value):
    return value[:4] + "***"


def mask(line):
    """Hide anything secret-looking in a line before it is printed."""
    for _, _, rx in SECRETS:
        line = rx.sub(lambda m: redact(m[0]), line)
    line = ASSIGN_QUOTED.sub(lambda m: m[0].replace(m[3], redact(m[3])), line)
    line = ASSIGN_BARE.sub(lambda m: m[0].replace(m[2], redact(m[2])), line)
    line = re.sub(r"://([^/\s:@]+):([^/\s@]+)@", "://***:***@", line)
    line = line.strip()
    return line[:160] + ("..." if len(line) > 160 else "")


# --- Line rules: (check, note, extensions, regex) ----------------------------

RULES = [
    ("DATA-1", "sensitive value written to SharedPreferences", {".dart"},
     rf"(?i)(?:pref\w*|sharedPreferences|box|_?storage)\??\.(?:setString|put)\s*\([^)]*{SENSITIVE}"),
    ("DATA-1", "sensitive value written to SharedPreferences", JVM,
     rf"(?i)\.putString\s*\([^)]*{SENSITIVE}"),
    ("DATA-1", "sensitive value written to UserDefaults", APPLE,
     rf"(?i)(?:UserDefaults|NSUserDefaults|defaults)\b.*\b(?:set|setObject)\b.*{SENSITIVE}"),
    ("DATA-1", "sensitive value written to AsyncStorage", JS,
     rf"(?i)AsyncStorage\.(?:setItem|multiSet)\s*\([^)]*{SENSITIVE}"),
    ("DATA-1", "weak Keychain accessibility class", APPLE,
     r"kSecAttrAccessibleAlways"),
    ("DATA-2", "password may be stored on the device", SOURCE_EXT,
     r"(?i)\.(?:setString|putString|setItem|setItemAsync|write|put|set)\s*\([^)]*[\"'][\w.-]*passw(?:or)?d"),
    ("DATA-3", "sensitive value may be logged", {".dart"},
     rf"(?i)\b(?:print|debugPrint|log|logger\.\w+)\s*\([^;]*{SENSITIVE}"),
    ("DATA-3", "HTTP logging interceptor; confirm it is debug-only", {".dart"},
     r"\b(?:LogInterceptor|PrettyDioLogger|HttpFormatter)\s*\("),
    ("DATA-3", "sensitive value may be logged", JVM,
     rf"(?i)\b(?:Log\.[vdiwe]|println|Timber\.[vdiwe])\s*\([^;]*{SENSITIVE}"),
    ("DATA-3", "HTTP body logging; confirm it is debug-only", JVM,
     r"HttpLoggingInterceptor\.Level\.(?:BODY|HEADERS)|Level\.BODY"),
    ("DATA-3", "sensitive value may be logged", APPLE,
     rf"(?i)\b(?:print|NSLog|debugPrint|os_log)\s*\([^;]*{SENSITIVE}"),
    ("DATA-3", "sensitive value may be logged", JS,
     rf"(?i)\bconsole\.\w+\s*\([^;]*{SENSITIVE}"),
    ("DATA-6", "weak hash; confirm it is not used for security", SOURCE_EXT,
     r"\b(?:md5|sha1)\.convert\(|getInstance\(\s*\"(?:MD5|SHA-?1)\"|Insecure\.(?:MD5|SHA1)|\bCC_(?:MD5|SHA1)\s*\(|CryptoJS\.(?:MD5|SHA1)\("),
    ("DATA-6", "weak cipher or mode", SOURCE_EXT,
     r"AES/ECB|AESMode\.ecb|\"(?:DES|DESede|RC4)(?:/|\")|getInstance\(\s*\"AES\"\s*\)|kCCOptionECBMode|kCCAlgorithm(?:DES|3DES|RC4)|mode\.ECB"),
    ("DATA-6", "hardcoded key or IV", SOURCE_EXT,
     r"\b(?:Key|IV)\.(?:fromUtf8|fromBase64|fromBase16)\(\s*[\"']|(?:SecretKeySpec|IvParameterSpec)\(\s*\"|Utf8\.parse\(\s*[\"']"),
    ("NET-2", "certificate callback; it must never accept bad certificates, and it is not a pinning hook", {".dart"},
     r"badCertificateCallback"),
    ("NET-2", "custom trust manager or hostname verifier", JVM,
     r"X509TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME|NoopHostnameVerifier"),
    ("NET-2", "WebView continues after a TLS error", JVM,
     r"handler\??\.proceed\(\)"),
    ("NET-2", "server trust accepted directly; confirm it is evaluated first", APPLE,
     r"URLCredential\(trust:|credentialForTrust:|allowsAnyHTTPSCertificate|AFSecurityPolicy.*None|allowInvalidCertificates\s*=\s*YES"),
    ("NET-3", "dio checks this only after the request was sent", {".dart"},
     r"\bvalidateCertificate\s*:"),
    ("AUTH-3", "biometric result may be used as a boolean", {".dart"},
     r"(?:auth\w*|_?localAuth\w*)\.authenticate\s*\("),
    ("AUTH-3", "biometric result may be used as a boolean", APPLE, r"\.?evaluatePolicy"),
    ("AUTH-3", "confirm a CryptoObject is passed", JVM, r"BiometricPrompt\s*\("),
    ("AUTH-3", "biometric result may be used as a boolean", JS,
     r"LocalAuthentication\.authenticateAsync|simplePrompt\s*\("),
    ("PLAT-1", "deep link handling; confirm input is validated", SOURCE_EXT,
     r"\b(?:AppLinks\(\)|getInitialLink|getInitialUri|uriLinkStream|onGenerateRoute|Linking\.(?:getInitialURL|addEventListener)|openURLContexts|application\(.*open url|getIntent\(\)\.getData\(\)|intent\??\.data)\b"),
    ("PLAT-3", "intent from extras or mutable PendingIntent", JVM,
     r"getParcelableExtra.*Intent|FLAG_MUTABLE"),
    ("PLAT-4", "JavaScript enabled in a WebView", {".dart"},
     r"JavaScriptMode\.unrestricted|JavascriptMode\.unrestricted|javaScriptEnabled:\s*true"),
    ("PLAT-4", "JavaScript bridge", {".dart"},
     r"addJavaScriptChannel|JavascriptChannel\(|addJavaScriptHandler"),
    ("PLAT-4", "WebView setting that widens access", JVM,
     r"setJavaScriptEnabled\(true\)|javaScriptEnabled\s*=\s*true|addJavascriptInterface|setAllow\w*File\w*\(true\)|allow\w*File\w*\s*=\s*true|MIXED_CONTENT_ALWAYS_ALLOW"),
    ("PLAT-4", "native message handler", APPLE, r"WKScriptMessageHandler|\bUIWebView\b"),
    ("PLAT-4", "WebView accepts any origin, or widens access", JS,
     r"originWhitelist=\{\[\s*['\"]\*|allowFileAccess(?:=\{true\}|\s|$)|allowUniversalAccessFromFileURLs|injectedJavaScript="),
    ("REV-3", "WebView debugging; confirm it is debug-only", SOURCE_EXT,
     r"setWebContentsDebuggingEnabled\(\s*true|isInspectable\s*=\s*true|enableDebugging\(\s*true"),
    ("SRV-2", "price or total computed in the app; confirm the server recomputes it", SOURCE_EXT,
     r"(?i)[\"'](?:total|total_?price|final_?price|discount|amount|is_?admin|role)[\"']\s*:\s*(?![\"'])\w*(?:total|price|discount|amount|admin|role)"),
]
RULES = [(c, n, e, re.compile(p)) for c, n, e, p in RULES]

HTTP_URL = re.compile(r"[\"'`>]http://([^/\"'`<\s:]+)")
HTTP_OK = re.compile(
    r"^(?:localhost|127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[?::1|"
    r"schemas\.|www\.w3\.org|xmlns|www\.apple\.com|ns\.adobe|purl\.org|java\.sun|"
    r".*\.(?:local|localhost|test)$|.*example\.(?:com|org)$|\$|\{)"
)

# Patterns whose presence suggests a protection exists: (extensions or None, regex)
SIGNALS = {
    "secure_storage": r"flutter_secure_storage|FlutterSecureStorage|AndroidKeyStore|EncryptedSharedPreferences|SecItemAdd|KeychainAccess|react-native-keychain|expo-secure-store",
    "certificate_pinning": r"<pin-set|CertificatePinner|NSPinnedDomains|setTrustedCertificates|http_certificate_pinning|ssl_pinning|TrustKit|react-native-ssl-pinning",
    "attestation": r"StandardIntegrityManager|IntegrityManagerFactory|play_integrity|app_attest|DCAppAttestService|firebase_app_check|FirebaseAppCheck|app-check",
    "runtime_protection": r"freerasp|flutter_jailbreak_detection|jailbreak_root_detection|safe_device|RootBeer|jail-monkey|IOSSecuritySuite",
    "screenshot_protection": r"FLAG_SECURE|screen_protector|no_screenshot|secure_application|expo-screen-capture|blockScreenCapture",
    "dart_obfuscation": r"--obfuscate\b",
    "forced_update": r"in_app_update|\bupgrader\b|AppUpdateManager|new_version|force_?update|min(?:imum)?_?(?:supported_?)?version|sp-react-native-in-app-updates",
    "signature_check": r"GET_SIGNING_CERTIFICATES|GET_SIGNATURES|signingInfo",
    "refresh_token_flow": r"(?i)refresh_?(?:token|jwt)",
    "logout": r"(?i)\b(?:log|sign)_?out\b",
}
SIGNALS = {k: re.compile(v) for k, v in SIGNALS.items()}
CI_HINT = re.compile(r"flutter\s+build\s+(?:apk|appbundle|ipa|ios)\b")
ANDROID = "{http://schemas.android.com/apk/res/android}"


class Scan:
    def __init__(self, root, max_per_check):
        self.root = root
        self.max = max_per_check
        self.leads = []
        self.seen = set()
        self.signals = {k: [] for k in SIGNALS}
        self.stacks = set()
        self.notes = []
        self.files_scanned = 0

    def rel(self, path):
        return path.relative_to(self.root).as_posix()

    def add(self, check, path, line, note, text=""):
        rel = self.rel(path)
        key = (check, rel, line, note)
        if key in self.seen:
            return
        self.seen.add(key)
        lead = {"check": check, "file": rel, "line": line, "note": note}
        if text:
            lead["text"] = mask(text)
        context = file_context(rel)
        if context:
            lead["context"] = context
        self.leads.append(lead)

    # -- walking --

    def files(self):
        for base, dirs, names in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.endswith((".xcframework", ".framework")))
            for name in sorted(names):
                path = Path(base) / name
                if not path.is_symlink():
                    yield path

    def run(self):
        paths = list(self.files())
        self.detect(paths)
        self.check_git(paths)
        for path in paths:
            if not wanted(path):
                continue
            try:
                if path.stat().st_size > MAX_BYTES:
                    self.notes.append(f"skipped, larger than 2 MB: {self.rel(path)}")
                    continue
                raw = path.read_bytes()
            except OSError as error:
                self.notes.append(f"unreadable: {self.rel(path)} ({error.strerror})")
                continue
            self.files_scanned += 1
            text = raw.decode("utf-8", "replace")
            self.scan_text(path, text)
            self.scan_special(path, raw, text)
        if "flutter" in self.stacks and not self.signals["dart_obfuscation"]:
            self.notes.append("REV-2: no '--obfuscate' found in any script, CI file or document")

    def detect(self, paths):
        for path in paths:
            name = path.name
            if name == "pubspec.yaml" and "flutter:" in read(path):
                self.stacks.add("flutter")
            elif name == "package.json" and re.search(r'"(?:react-native|expo)"\s*:', read(path)):
                self.stacks.add("react-native")
            elif name == "AndroidManifest.xml":
                self.stacks.add("android")
            elif name == "Info.plist" or name == "project.pbxproj":
                self.stacks.add("ios")

    # -- git --

    def check_git(self, paths):
        try:
            out = subprocess.run(
                ["git", "-C", str(self.root), "ls-files", "-z"],
                capture_output=True, timeout=30, check=True,
            ).stdout
            tracked = {p.decode("utf-8", "replace") for p in out.split(b"\0") if p}
        except (OSError, subprocess.SubprocessError):
            tracked = None
            self.notes.append("not a Git repository: tracked files and history were not checked")
        for path in paths:
            name, rel = path.name, self.rel(path)
            if path.suffix in KEYSTORE_EXT or name in ("key.properties", "keystore.properties"):
                check, what = "SIGN-1", "signing file"
            elif re.fullmatch(r"\.env(?:\..+)?|.+\.env", name) and not re.search(r"example|sample|template", name):
                check, what = "SEC-3", "environment file"
            else:
                continue
            if tracked is None:
                state = "present; Git status unknown"
            elif rel in tracked:
                state = "TRACKED BY GIT"
            else:
                state = "present locally, not tracked; check history"
            self.add(check, path, 0, f"{what} {state}")

    # -- generic line scan --

    def scan_text(self, path, text):
        ext = path.suffix
        is_env = path.name.startswith(".env") or ext == ".env"
        bare_ok = is_env or ext in {".properties", ".xcconfig"}
        for number, line in enumerate(text.splitlines(), 1):
            if len(line) > 5000:
                line = line[:5000]
            for key, rx in SIGNALS.items():
                hits = self.signals[key]
                if len(hits) < 5 and ext != ".md" and rx.search(line):
                    hits.append(f"{self.rel(path)}:{number}")
            if (ext in {".md", ".html"} and not self.is_asset(path)) or TRANSLATION.search(self.rel(path)):
                self.scan_secrets(path, number, line, known_only=True)
                continue
            self.scan_secrets(path, number, line, bare_ok=bare_ok)
            commented = line.lstrip().startswith(COMMENT)
            for check, note, exts, rx in RULES:
                if ext in exts and not commented and rx.search(line):
                    self.add(check, path, number, note, line)
            if "http://" in line and (ext in SOURCE_EXT or is_env or ext in {".json", ".gradle", ".kts", ".xml"}):
                found = HTTP_URL.search(line) or (is_env and re.search(r"=\s*http://([^/\s:]+)", line))
                if found and not HTTP_OK.match(found[1]) and not commented:
                    self.add("NET-1", path, number, "cleartext URL", line)
            if CI_HINT.search(line) and "--obfuscate" not in line and ext != ".dart":
                self.add("REV-2", path, number, "release command without --obfuscate; check whether it continues on other lines", line)

    def is_asset(self, path):
        return "assets" in path.parts

    def scan_secrets(self, path, number, line, known_only=False, bare_ok=False):
        found = False
        for check, name, rx in SECRETS:
            if rx.search(line):
                self.add(check, path, number, name, line)
                found = True
        if found or known_only:
            return
        match = ASSIGN_QUOTED.search(line)
        value = match[3] if match else None
        if not match and bare_ok:
            match = ASSIGN_BARE.search(line)
            value = match[2] if match else None
        if not value or PLACEHOLDER.search(value):
            return
        if WORDY.match(value) and not (bare_ok and len(value) >= 6 and " " not in value):
            return
        if VERSION.match(value) or value.startswith(("http://", "https://", "/", "assets/", "@", "$")):
            return
        check = "SIGN-1" if re.search(r"(?i)store_?password|key_?password", match[1]) else "SEC-1"
        self.add(check, path, number, f"hardcoded value for '{match[1]}'", line)

    # -- structured files --

    def scan_special(self, path, raw, text):
        name = path.name
        if name == "AndroidManifest.xml":
            self.manifest(path, text)
        elif path.suffix == ".xml" and "<network-security-config" in text:
            self.network_config(path, text)
        elif path.suffix == ".plist":
            self.plist(path, raw, text)
        elif path.suffix == ".entitlements" and re.search(r"get-task-allow</key>\s*<true", text):
            self.add("REV-3", path, line_of(text, "get-task-allow"), "get-task-allow is true; confirm it is not used for release")
        elif name in ("build.gradle", "build.gradle.kts"):
            self.gradle(path, text)
        elif path.suffix == ".pro" and (m := re.search(r"^\s*(-keep class \*\* ?\{ ?\*; ?\}|-dontobfuscate)", text, re.M)):
            self.add("REV-1", path, line_at(text, m.start(1)), "rule disables obfuscation", m[1])
        elif name == "pubspec.yaml":
            for m in re.finditer(r"^\s*-\s*([^\s#]*\.env[^\s#]*)", text, re.M):
                self.add("SEC-1", path, line_at(text, m.start(1)), "environment file is bundled into the app", m[0])
            for m in re.finditer(r"^\s+git:", text, re.M):
                self.add("DEP-1", path, line_at(text, m.end()), "Git dependency; confirm 'ref' is a commit or tag")
            if not (path.parent / "pubspec.lock").exists():
                self.add("DEP-1", path, 0, "no pubspec.lock next to pubspec.yaml")
        elif name == "package.json" and '"dependencies"' in text:
            locks = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")
            if not any((path.parent / lock).exists() for lock in locks):
                self.add("DEP-1", path, 0, "no lock file next to package.json")
        elif path.suffix == ".rules" or name in ("database.rules.json",):
            for m in re.finditer(r"allow [\w, ]+:\s*if\s+true|\"\.(?:read|write)\"\s*:\s*\"?true", text):
                self.add("SEC-2", path, line_at(text, m.start()), "Firebase rule is open to everyone", m[0])
        if path.suffix == ".json" and '"service_account"' in text and "private_key" in text:
            self.add("SEC-1", path, line_of(text, "private_key"), "Google service account key file")

    def xml(self, path, text):
        if "<!DOCTYPE" in text or "<!ENTITY" in text:
            self.notes.append(f"XML with a DOCTYPE was not parsed, read it by hand: {self.rel(path)}")
            return None
        try:
            return ET.fromstring(text)
        except ET.ParseError:
            self.notes.append(f"XML could not be parsed, read it by hand: {self.rel(path)}")
            return None

    def manifest(self, path, text):
        # Debug and test manifests do not ship.
        if file_context(self.rel(path)):
            return
        root = self.xml(path, text)
        if root is None:
            return
        names = [p.get(ANDROID + "name", "").split(".")[-1] for p in root.iter("uses-permission")]
        names = [n for n in names if n not in ("INTERNET", "ACCESS_NETWORK_STATE", "WAKE_LOCK", "VIBRATE")]
        if names:
            self.add("PLAT-5", path, line_of(text, names[0]), "confirm a feature needs each of: " + ", ".join(names))
        app = root.find("application")
        if app is None:
            return
        if app.get(ANDROID + "debuggable") == "true":
            self.add("REV-3", path, line_of(text, "android:debuggable"), "android:debuggable is true")
        if app.get(ANDROID + "usesCleartextTraffic") == "true":
            self.add("NET-1", path, line_of(text, "usesCleartextTraffic"), "cleartext traffic allowed for the whole app")
        backup = app.get(ANDROID + "allowBackup")
        rules = app.get(ANDROID + "dataExtractionRules")
        # Library manifests have no launcher; the app's own manifest decides on backups.
        if "android.intent.category.LAUNCHER" not in text:
            pass
        elif backup != "false":
            self.add("DATA-4", path, line_of(text, "allowBackup") or line_of(text, "<application"),
                     "backup enabled" + ("" if backup else " by default") + ("; review the extraction rules" if rules else ", no dataExtractionRules"))
        elif not rules:
            self.add("DATA-4", path, line_of(text, "allowBackup"),
                     "allowBackup is false but dataExtractionRules is missing (device transfer on Android 12+)")
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for item in app.iter(kind):
                self.component(path, text, kind, item)

    def component(self, path, text, kind, item):
        name = item.get(ANDROID + "name", "?")
        line = line_of(text, f'"{name}"')
        filters = item.findall("intent-filter")
        launcher = any(
            c.get(ANDROID + "name", "").endswith("category.LAUNCHER") for f in filters for c in f.iter("category")
        )
        exported = item.get(ANDROID + "exported")
        if (exported == "true" or (exported is None and filters)) and not launcher and not item.get(ANDROID + "permission"):
            self.add("PLAT-3", path, line, f"exported {kind} without a permission: {name}")
        for f in filters:
            schemes = {d.get(ANDROID + "scheme") for d in f.iter("data")} - {None}
            if not schemes or not any(c.get(ANDROID + "name", "").endswith("BROWSABLE") for c in f.iter("category")):
                continue
            custom = schemes - {"http", "https"}
            if custom:
                self.add("PLAT-2", path, line_of(text, f'"{sorted(custom)[0]}"'),
                         f"custom scheme {sorted(custom)}: any app can claim it")
            if schemes & {"http", "https"} and f.get(ANDROID + "autoVerify") != "true":
                self.add("PLAT-2", path, line, "web link filter without android:autoVerify")

    def network_config(self, path, text):
        if file_context(self.rel(path)):
            return
        root = self.xml(path, text)
        if root is None:
            return
        for node in root:
            if node.tag == "debug-overrides":
                continue
            for item in [node, *node.iter("domain-config")]:
                if item.get("cleartextTrafficPermitted") == "true":
                    domains = [d.text for d in item.findall("domain")]
                    self.add("NET-1", path, line_of(text, 'cleartextTrafficPermitted="true"'),
                             f"cleartext allowed for {domains or 'all domains'}")
            for cert in node.iter("certificates"):
                if cert.get("src") == "user":
                    self.add("NET-4", path, line_of(text, 'src="user"'), "user-installed CAs trusted outside debug-overrides")
            for pins in node.iter("pin-set"):
                count = len({(p.text or "").strip() for p in pins.findall("pin")})
                expiry = pins.get("expiration", "none")
                self.add("NET-3", path, line_of(text, "<pin-set"), f"{count} distinct pin(s), expiration: {expiry}")

    def plist(self, path, raw, text):
        try:
            data = plistlib.loads(raw)
        except Exception:  # malformed or templated plist
            self.notes.append(f"plist could not be parsed, read it by hand: {self.rel(path)}")
            return
        if not isinstance(data, dict):
            return
        ats = data.get("NSAppTransportSecurity") or {}
        for key in ("NSAllowsArbitraryLoads", "NSAllowsArbitraryLoadsInWebContent"):
            if ats.get(key) is True:
                self.add("NET-1", path, line_of(text, key), f"{key} is true")
        for domain, rule in (ats.get("NSExceptionDomains") or {}).items():
            if isinstance(rule, dict) and rule.get("NSExceptionAllowsInsecureHTTPLoads") and domain != "localhost":
                self.add("NET-1", path, line_of(text, domain), f"insecure HTTP allowed for {domain}")
        for domain, rule in (ats.get("NSPinnedDomains") or {}).items():
            pins = {
                i.get("SPKI-SHA256-BASE64")
                for k in ("NSPinnedCAIdentities", "NSPinnedLeafIdentities")
                for i in (rule.get(k) or [])
            }
            self.add("NET-3", path, line_of(text, domain), f"{len(pins)} distinct pin(s) for {domain}")
        for entry in data.get("CFBundleURLTypes") or []:
            for scheme in entry.get("CFBundleURLSchemes") or []:
                self.add("PLAT-2", path, line_of(text, scheme), f"custom scheme '{scheme}': other apps can register it")
        usage = [k for k in data if k.startswith("NS") and k.endswith("UsageDescription")]
        if usage:
            self.add("PLAT-5", path, line_of(text, usage[0]), "confirm a feature needs each of: " + ", ".join(usage))

    def gradle(self, path, text):
        types = block(text, r"\bbuildTypes\b")
        if types is None:
            return
        offset, body = types
        release = block(body, r"(?:\brelease\b|(?:getByName|named|create)\(\s*\"release\"\s*\))")
        start, rel_body = release if release else (0, "")
        base = offset + start

        def at(pattern):
            m = re.search(pattern, rel_body)
            return line_at(text, base + m.start()) if m else None

        if n := at(r"signingConfig.*debug"):
            self.add("SIGN-2", path, n, "release build signed with the debug key")
        if n := at(r"(?:isDebuggable|debuggable)\s*=?\s*\(?true"):
            self.add("REV-3", path, n, "release build is debuggable")
        if n := at(r"(?:isMinifyEnabled|minifyEnabled)\s*=?\s*\(?false"):
            self.add("REV-1", path, n, "R8 is turned off for release")
        elif "flutter" not in self.stacks and "com.android.application" in text and not at(r"[mM]inifyEnabled"):
            self.add("REV-1", path, line_at(text, base), "R8 is not enabled for release")

    def result(self):
        counts = Counter(lead["check"] for lead in self.leads)
        shown, used = [], Counter()
        # Shipping code first, so a cap never hides it behind tests.
        for lead in sorted(self.leads, key=lambda l: ("context" in l, l["check"], l["file"], l["line"])):
            used[lead["check"]] += 1
            if used[lead["check"]] <= self.max:
                shown.append(lead)
        return {
            "root": str(self.root),
            "stacks": sorted(self.stacks),
            "files_scanned": self.files_scanned,
            "lead_counts": dict(sorted(counts.items())),
            "leads": shown,
            "signals": {k: v or False for k, v in self.signals.items()},
            "notes": self.notes,
        }


def read(path):
    try:
        return path.read_text("utf-8", "replace")
    except OSError:
        return ""


def wanted(path):
    if path.name.endswith((".lock", ".g.dart", ".freezed.dart", ".min.js")) or path.name in ("package-lock.json", "pnpm-lock.yaml"):
        return False
    return (
        path.suffix in SOURCE_EXT | CONFIG_EXT
        or path.name.startswith(".env")
        or path.name in ("Makefile", "Fastfile", "Podfile", "Jenkinsfile", "Dockerfile")
    )


def file_context(rel):
    """Say why a file probably does not ship, or None."""
    parts = rel.split("/")
    if any(p in ("test", "tests", "androidTest", "integration_test", "__tests__", "e2e") or p.endswith("Tests") for p in parts[:-1]) or re.search(r"(?:\.(?:test|spec)\.[jt]sx?|_test\.dart)$", rel):
        return "test code"
    if "src" in parts and parts[parts.index("src") + 1: parts.index("src") + 2] in (["debug"], ["profile"]):
        return "debug or profile only"
    if any(p in ("example", "examples") for p in parts[:-1]) or re.search(r"\.(?:example|sample|template)$", rel):
        return "example"
    return None


def line_at(text, index):
    return text.count("\n", 0, index) + 1


def line_of(text, needle):
    index = text.find(needle)
    return line_at(text, index) if index >= 0 else 0


def block(text, header):
    """Return (offset, body) of the first `header { ... }`, or None."""
    m = re.search(header + r"\s*\{", text)
    if not m:
        return None
    depth, start = 1, m.end()
    for i in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return start, text[start:i]
    return start, text[start:]


def main():
    parser = argparse.ArgumentParser(description="Find leads for a mobile security audit.")
    parser.add_argument("root", type=Path)
    parser.add_argument("--max-per-check", type=int, default=25)
    args = parser.parse_args()
    root = args.root.resolve()
    if not root.is_dir():
        sys.exit(f"Not a directory: {args.root}")
    scan = Scan(root, args.max_per_check)
    scan.run()
    if not scan.stacks:
        scan.notes.append("no mobile project detected; check that this is the right folder")
    json.dump(scan.result(), sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
