# React Native recipes

Use the Android and iOS files for native configuration. In Expo managed projects, make native changes through `app.json`, `expo-build-properties` or a config plugin. Edits in generated `android/` and `ios/` folders are lost on the next prebuild.

## Token storage (DATA-1)

Replace `AsyncStorage` for tokens with `expo-secure-store` (Expo) or `react-native-keychain`:

```ts
import * as SecureStore from 'expo-secure-store';

const options = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

export const saveToken = (t: string) => SecureStore.setItemAsync('refresh_token', t, options);
export const readToken = () => SecureStore.getItemAsync('refresh_token');
export const clearToken = () => SecureStore.deleteItemAsync('refresh_token');
```

Exclude the token from persisted Redux or Zustand state too, or it is written back to plain storage. If using encrypted MMKV, generate the key randomly and keep it in the Keychain or Keystore.

## Secrets (SEC-1)

`EXPO_PUBLIC_*`, `react-native-config`, `@env` and Expo `extra` values are all inside the bundle. Move the call to a server.

## Logs (DATA-3)

Guard with `if (__DEV__)`, or remove them from production with `babel-plugin-transform-remove-console`.

## Pinning (NET-3) - ask first

`fetch` uses the platform network stacks, so the native configuration from the Android and iOS files applies. Test it on both platforms, since a custom HTTP client can change this.

## WebView (PLAT-4)

```tsx
const ALLOWED = new Set(['example.com', 'www.example.com']);

const isAllowed = (raw: string) => {
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' && ALLOWED.has(url.hostname);
  } catch {
    return false;
  }
};

<WebView
  source={{ uri }}
  originWhitelist={['https://*']}
  onShouldStartLoadWithRequest={(request) => isAllowed(request.url)}
  allowFileAccess={false}
/>
```

Check that `URL` is fully implemented in the project's runtime; older React Native versions need `react-native-url-polyfill`. In `onMessage`, check `event.nativeEvent.url` with the same function and validate the data. Do not put tokens in `injectedJavaScript`.

## Deep links (PLAT-1)

Validate in the `linking` configuration (`getStateFromPath`) and keep login checks in the navigator, not only on the first screen.

## Release (REV-1, REV-2)

Turn on R8 for Android (`enableProguardInReleaseBuilds` or `minifyEnabled`), keep Hermes on, upload source maps privately to the crash service, and never bundle them. If using over-the-air updates, turn on code signing for updates and limit who can publish.
