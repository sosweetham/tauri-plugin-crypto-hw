# Tauri Plugin crypto-hw

A [Tauri 2](https://v2.tauri.app) plugin for keys an app can use but never read. On a phone it makes a signing key in the security chip (the Secure Enclave on iOS, StrongBox on Android) and signs text with it. On every platform `seal` turns a piece of text into one opaque string for this device alone, and `open` reads it back. How strong that is depends on [what holds the key](#platforms).

**Documentation: https://www.kodski.com/docs/crypto-hw**

<p>
  <img src="https://raw.githubusercontent.com/sosweetham/tauri-plugin-crypto-hw/main/media/sign-ios.webp" width="240" alt="iOS: a public key, a signed message and a note saying this key signed this message">
  <img src="https://raw.githubusercontent.com/sosweetham/tauri-plugin-crypto-hw/main/media/seal-ios.webp" width="240" alt="iOS: a sealed secret held by a security chip, and the opened text">
  <img src="https://raw.githubusercontent.com/sosweetham/tauri-plugin-crypto-hw/main/media/seal-android.webp" width="240" alt="Android emulator: the same secret held by the system, and the opened text">
</p>

## Install

crates.io only has 0.1.0, which cannot seal, open or remove and makes up its answers on a desktop. Until a newer one is published, take the crate from here, at the commit the npm package was published from:

```bash
cd src-tauri
cargo add tauri-plugin-crypto-hw --git https://github.com/sosweetham/tauri-plugin-crypto-hw --rev 59da4b8
cd ..
pnpm add @sosweetham/tauri-plugin-crypto-hw-api
```

Register it in `src-tauri/src/lib.rs`:

```rust
tauri::Builder::default()
    .plugin(tauri_plugin_crypto_hw::init())
```

And allow it in `src-tauri/capabilities/default.json`:

```json
"permissions": ["core:default", "crypto-hw:default"]
```

## Platforms

| Platform | Sign & verify  | Seal & open | What holds a sealing key                            |
| -------- | -------------- | ----------- | --------------------------------------------------- |
| Linux    | x              | ✓           | the keyring, else a key file                        |
| Windows  | x              | ✓           | the TPM, else the system's own protection           |
| macOS    | x              | ✓           | the Secure Enclave, else the keychain, else a file  |
| Android  | with StrongBox | ✓           | StrongBox where the phone has it, else the keystore |
| iOS      | ✓              | ✓           | the Secure Enclave                                  |

An `x` means the call is refused on that platform rather than answered. `generate`, `exists`,
`getPublicKey`, `signPayload` and `verifySignature` reject on a desktop, saying signing keys are
kept on phones and tablets. Sealing works everywhere.

Signing keys on Android live in StrongBox or nowhere. On a phone without it, and on the emulator, `generate` rejects.

`backing`, on every `seal` and `open`, says where the key lives:

- `hardware` — a key that never leaves a secure element, TPM, StrongBox or Secure Enclave.
- `system` — the operating system's own protected store, bound to this user on this device.
- `software` — a key file under the app's data directory. Somebody who copies that file and the sealed string can open it elsewhere.

On Windows, and in a Linux keyring, a name is shared by every app of the same user that uses this plugin, so start it with your app's identifier there, like `com.example.notes.diary`.

A sealed string is `<scheme>:<base64url-without-padding>` — one opaque string, safe to store as long as its key is, and readable by `open` on the device that sealed it.

## API

### Signing

```ts
import {
  exists,
  generate,
  getPublicKey,
  signPayload,
  verifySignature,
} from "@sosweetham/tauri-plugin-crypto-hw-api";

// Makes a P-256 key, or keeps the one that is there. Rejects if the phone
// has no security chip for it.
await generate("login");
await exists("login"); // true

// "0x" and hex: 65 bytes starting 04 on iOS, 91 bytes starting 3059 on Android.
const publicKey = await getPublicKey("login");

// ECDSA over SHA-256 of the text, DER encoded, in base58btc with a "z" in front.
const signature = await signPayload("login", "Ham books the 9:40 ferry, 2 seats");
await verifySignature("login", "Ham books the 9:40 ferry, 2 seats", signature); // true
```

[Checking a signature on a server](https://www.kodski.com/docs/crypto-hw/server) takes a few lines of Node.

### Sealing

```ts
import { open, remove, seal } from "@sosweetham/tauri-plugin-crypto-hw-api";

// Keeps a piece of text under a name. Rejects if this device cannot keep a secret.
const { sealed, backing } = await seal("diary", "The spare key is under the blue pot");

// Reads it back. Rejects if nothing is kept under that name, or if the string
// was sealed on another device.
const { plaintext } = await open("diary", sealed);

// Removes the sealing key, so nothing sealed with it opens again. On a phone
// the signing key of the same name goes too. Resolves to false if there was
// no sealing key. A "dpapi:" string from Windows has no key of its own and
// still opens afterwards, so delete the sealed string as well.
await remove("diary");
```

The [example app](https://github.com/sosweetham/tauri-plugin-crypto-hw/tree/main/examples/tauri-app) uses every call.

### Default Permission

This permission set configures which
crypto features are by default exposed.

##### Granted Permissions

It allows access to all crypto commands.

##### This default permission set includes the following:

- `allow-generate`
- `allow-exists`
- `allow-get-public-key`
- `allow-sign-payload`
- `allow-verify-signature`
- `allow-seal`
- `allow-open`
- `allow-delete`

### Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`crypto-hw:allow-delete`

</td>
<td>

Enables the delete command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-delete`

</td>
<td>

Denies the delete command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-exists`

</td>
<td>

Enables the exists command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-exists`

</td>
<td>

Denies the exists command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-generate`

</td>
<td>

Enables the generate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-generate`

</td>
<td>

Denies the generate command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-get-public-key`

</td>
<td>

Enables the get_public_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-get-public-key`

</td>
<td>

Denies the get_public_key command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-open`

</td>
<td>

Enables the open command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-open`

</td>
<td>

Denies the open command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-seal`

</td>
<td>

Enables the seal command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-seal`

</td>
<td>

Denies the seal command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-sign-payload`

</td>
<td>

Enables the sign_payload command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-sign-payload`

</td>
<td>

Denies the sign_payload command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:allow-verify-signature`

</td>
<td>

Enables the verify_signature command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`crypto-hw:deny-verify-signature`

</td>
<td>

Denies the verify_signature command without any pre-configured scope.

</td>
</tr>
</table>
