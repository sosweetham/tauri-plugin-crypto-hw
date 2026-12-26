# Pocket keys

A small app that uses every call in the plugin: it makes a signing key, signs and verifies a message, and seals and opens a secret.

From the root of the repository, build the JavaScript package once:

```bash
pnpm install && pnpm build
```

Then run the app from this folder:

```bash
pnpm install
pnpm tauri ios dev
pnpm tauri android dev
```

The Android emulator has no StrongBox, so there `Make a key` says so and stops. Sealing works on it.

Building for iOS with Xcode 27 needs `rustup component add llvm-tools`, or the link step fails with `Undefined symbols: _init_plugin_crypto`.
