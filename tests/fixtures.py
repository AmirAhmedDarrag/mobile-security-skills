"""Small Flutter projects for the tests: one vulnerable, one clean.

Fake keys are assembled at run time so that no key-shaped string is committed.
Run `python3 tests/fixtures.py <folder>` to write both projects to disk.
"""
import sys
from pathlib import Path

STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dcFAKE"
GOOGLE = "AI" + "za" + "SyFAKE" + "0" * 29 + "x"
PASSWORD = "Sup3r" + "Secret!9"

VULNERABLE = {
    "pubspec.yaml": "name: shop\ndependencies:\n  flutter:\n    sdk: flutter\n  dio: ^5.0.0\n  shared_preferences: ^2.0.0\nflutter:\n  assets:\n    - assets/.env\n",
    "assets/.env": f"STRIPE_SECRET_KEY={STRIPE}\nAPI_URL=http://api.shop-prod.io/v1\n",
    "lib/config.dart": f"const mapsKey = '{GOOGLE}';\nconst adminPassword = '{PASSWORD}';\n",
    "lib/api.dart": """import 'dart:io';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:shared_preferences/shared_preferences.dart';

class Api {
  final dio = Dio(BaseOptions(baseUrl: 'http://api.shop-prod.io/v1'));

  Api() {
    dio.httpClientAdapter = IOHttpClientAdapter(createHttpClient: () {
      final client = HttpClient();
      client.badCertificateCallback = (cert, host, port) => true;
      return client;
    });
    dio.interceptors.add(LogInterceptor(requestBody: true));
  }

  Future<void> login(String email, String password) async {
    final res = await dio.post('/login', data: {'email': email, 'password': password});
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('access_token', res.data['token']);
    await prefs.setString('password', password);
    print('token: ${res.data['token']}');
  }

  Future<Response> order(int id) => dio.get('/orders/$id');

  Future<void> checkout(double price, double discount) =>
      dio.post('/checkout', data: {'total': price - discount});

  Future<void> logout() async {}
}
""",
    "lib/web.dart": """import 'package:flutter/material.dart';
import 'package:webview_flutter/webview_flutter.dart';

class LinkPage extends StatelessWidget {
  const LinkPage({super.key, required this.link});
  final Uri link; // comes from the shop:// deep link

  @override
  Widget build(BuildContext context) {
    final controller = WebViewController()
      ..setJavaScriptMode(JavaScriptMode.unrestricted)
      ..addJavaScriptChannel('Native', onMessageReceived: (m) {})
      ..loadRequest(Uri.parse(link.queryParameters['url']!));
    return WebViewWidget(controller: controller);
  }
}
""",
    "android/key.properties": f"storePassword={PASSWORD}\nkeyPassword={PASSWORD}\nkeyAlias=upload\nstoreFile=upload.jks\n",
    "android/app/build.gradle": """plugins { id "com.android.application" }
android {
    buildTypes {
        release {
            signingConfig signingConfigs.debug
            minifyEnabled false
        }
    }
}
""",
    "android/app/src/main/AndroidManifest.xml": """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.READ_CONTACTS"/>
    <application android:label="shop" android:usesCleartextTraffic="true"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.DEFAULT"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="shop"/>
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="true"/>
    </application>
</manifest>
""",
    "android/app/src/main/res/xml/network_security_config.xml": """<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors><certificates src="system"/><certificates src="user"/></trust-anchors>
    </base-config>
</network-security-config>
""",
    "ios/Runner/Info.plist": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
<key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key><array><string>shop</string></array></dict></array>
</dict></plist>
""",
    "release.sh": "flutter build appbundle --release\n",
}

CLEAN = {
    "pubspec.yaml": "name: notes\ndependencies:\n  flutter:\n    sdk: flutter\n  flutter_secure_storage: ^11.0.0\nflutter:\n  assets:\n    - assets/images/\n",
    "pubspec.lock": "packages: {}\n",
    "lib/api.dart": """import 'package:flutter/foundation.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

const baseUrl = 'https://api.notes-app.io';
const devUrl = 'http://10.0.2.2:8080';
const passwordLabel = 'Enter your password';
const forgotPasswordRoute = '/auth/forgot-password';
const apiKeyHeader = 'X-Api-Key-Name';
// Never set badCertificateCallback here.

class TokenStore {
  final storage = const FlutterSecureStorage();
  Future<void> save(String value) => storage.write(key: 'access_token', value: value);
  Future<void> setTheme(dynamic prefs) => prefs.setString('theme', 'dark');
  void trace(int count) { if (kDebugMode) debugPrint('loaded $count notes'); }
}
""",
    "lib/l10n/app_en.arb": '{"passwordTooShort": "Use at least 8 characters"}\n',
    "tool/package.json": '{"devDependencies": {"credential-providers": "^3.1.0"}}\n',
    "android/app/build.gradle.kts": """plugins { id("com.android.application") }
android {
    buildTypes {
        release { signingConfig = signingConfigs.getByName("release") }
        debug { signingConfig = signingConfigs.getByName("debug") }
    }
}
""",
    "android/app/src/main/AndroidManifest.xml": """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET"/>
    <application android:allowBackup="false" android:dataExtractionRules="@xml/data_extraction_rules"
        android:networkSecurityConfig="@xml/network_security_config">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
    </application>
</manifest>
""",
    "android/app/src/debug/AndroidManifest.xml": """<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:usesCleartextTraffic="true"/>
</manifest>
""",
    "android/app/src/main/res/xml/network_security_config.xml": """<network-security-config>
    <base-config cleartextTrafficPermitted="false"/>
    <debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>
</network-security-config>
""",
    "release.sh": "flutter build appbundle --release --obfuscate --split-debug-info=build/symbols\n",
}


def write(project, root):
    for name, content in project.items():
        path = Path(root) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    target = Path(sys.argv[1])
    write(VULNERABLE, target / "vulnerable")
    write(CLEAN, target / "clean")
