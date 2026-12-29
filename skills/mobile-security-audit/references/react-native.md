# React Native

Also read the Android and iOS files for the native folders. For Expo managed projects without native folders, read `app.json` or `app.config.*` and any config plugins.

## Start here

`package.json`, `app.json`, `metro.config.js`, `babel.config.js`, the API client, the storage wrapper, navigation linking, and every `<WebView`.

## Details that are easy to get wrong

**SEC-1:** The JavaScript bundle ships with the app. Hermes bytecode is still readable: strings can be extracted. `react-native-config`, `@env` imports, `EXPO_PUBLIC_*` and `extra` in the Expo config are all embedded.

**DATA-1:** `AsyncStorage` is not encrypted. MMKV is unencrypted unless given a key, and a hardcoded key does not count. Expected: `react-native-keychain` or `expo-secure-store`. Check persisted Redux or Zustand state, which often contains the token.

**DATA-3:** `console.log` remains in release unless a Babel plugin removes it or it is guarded by `__DEV__`.

**NET-3:** `fetch` uses the platform stacks, so native pinning configuration applies to it. Confirm on both platforms.

**PLAT-4:** In `<WebView>`, check `originWhitelist={['*']}`, `onMessage` handlers that trust any message, `injectedJavaScript` containing tokens, `allowFileAccess` and `allowUniversalAccessFromFileURLs`.

**REV-2:** Source maps must not ship in the app or sit in a public location. Over-the-air updates (EAS Update, CodePush-style services) can replace app code, so check code signing for updates and who can publish.

**DEP-1:** Check that a single lock file is committed, and look at `postinstall` scripts from unfamiliar packages.
