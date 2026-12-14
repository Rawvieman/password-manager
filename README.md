# Password Manager

**Post-quantum by design.** Nothing stolen from the server or recorded on the wire today becomes readable with a future quantum computer: vault encryption is symmetric with 256-bit keys, transport uses hybrid ML-KEM TLS, and a device-held account secret closes the elliptic-curve gap in OPAQUE. Details in Section 2.1.

Zero-knowledge vault: the server stores only ciphertext and OPAQUE records, the browser extension holds the only key. This README is the project specification: Sections 1–9 define the protocol, Sections 10–12 define the implementation. Keep them in sync.

Shares its authentication and key-wrapping design with sahi-chap, plus an account secret mixed into the OPAQUE input for quantum resistance. Where this spec says "same as sahi-chap" the construction is identical apart from the `pm/` label strings.

**Scope for v1:** registration, unlock, lock, new-device setup, vault items (logins only), sync across devices, autofill on click, password generator, master-password change, mnemonic recovery, recovery phrase display, vault key rotation. Out of scope: offline unlock, device pairing, sharing between users, organisations, TOTP, attachments, non-Chrome browsers, mobile.

---

## 1. Goals and threat model

### Goals

1. The server cannot read any vault item, ever. Not with the database, not with the OPAQUE server keys, not with both, not with a quantum computer, and not when the master password is weak.
2. A stolen database or recorded traffic reveals no passwords, no vault keys, and nothing that permits an offline guess at the master password, even to an attacker with a quantum computer.
3. Autofill only ever offers credentials for the exact origin the page is on.
4. Master password can change without re-encrypting the vault.
5. Vault is recoverable from a 24-word mnemonic alone.
6. Two devices editing the same vault never silently lose a write.

### Threats defended against

- Database compromise, including OPAQUE records and all ciphertext.
- Full server compromise: database plus OPAQUE server keys.
- Malicious or compromised server operator.
- A future quantum computer applied to stolen data, recorded traffic, or the OPAQUE server's responses ("harvest now, decrypt later").
- Stolen session token (yields ciphertext only).
- Phishing pages that imitate a login form on a look-alike origin.
- Page scripts attempting to read what the extension injects.

### Threats NOT defended against

- Compromised browser, OS, or another extension with debugging privileges. No vault survives a keylogger.
- Stolen device plus a weak master password. The device holds `account_secret`, so the thief needs only the password. Classically every guess still goes through the server and its lockout. An attacker who also has a quantum computer can recover the per-user OPRF key from one login request and then guess offline at Argon2id speed.
- Quantum attacker impersonating the server inside the OPAQUE key exchange (3DH on ristretto255). They learn neither the password nor `account_secret`, and cannot forge `wrapped_vk` or items, which the client would reject. TLS (Section 7) is the outer defence. Closed by a hybrid ML-KEM key exchange once the TypeScript OPAQUE library supports one (Section 8).
- Browser memory forensics while unlocked.

---

## 2. Primitives

Same as sahi-chap: OPAQUE (RFC 9807, ristretto255-SHA512, Argon2id KSF), HKDF-SHA256, XChaCha20-Poly1305, SHA-256, BIP39 24 words. No signatures and no canonical JSON: nothing in this system is signed.

Transport: TLS 1.3 with the hybrid X25519MLKEM768 key exchange.

All HKDF `info` strings and AEAD associated data are prefixed with `pm/` and versioned.

### 2.1 Quantum resistance

| Component | Primitive | Against a quantum computer |
|---|---|---|
| Item and `vk` encryption | XChaCha20-Poly1305, 256-bit keys | Safe. Grover's algorithm leaves about 128-bit security. |
| Key derivation, hashing | HKDF-SHA256, SHA-256 | Safe. |
| Password stretching | Argon2id | Safe. |
| Recovery proof | SHA-256 of an HKDF-derived token | Safe. |
| Transport | TLS 1.3, X25519MLKEM768 | Safe while either half of the hybrid holds. Required by Section 7. |
| OPAQUE OPRF | ristretto255 | Broken: one login request reveals the per-user OPRF key. Neutralised by `account_secret` in the OPAQUE input (Section 3), which turns any offline guess into a 256-bit search. |
| OPAQUE key exchange | 3DH on ristretto255 | Broken. Its session key is unused and impersonation gains nothing (Section 1). Upgrade path in Section 8. |

The rule this table enforces: every secret that protects the vault reaches the server, the database, or the wire only behind a symmetric primitive or a hybrid post-quantum key exchange. The elliptic-curve parts of OPAQUE are kept for their classical guarantees and are never the last line of defence.

---

## 3. Key material

### Per user

| Name | Where | Description |
|---|---|---|
| `vk` | client only, `chrome.storage.session` while unlocked | 32 random bytes. The vault key. Encrypts every item directly. |
| `mnemonic` | never stored; shown at registration and on request (Section 4.11) | `BIP39.encode(vk)`. The recovery credential, and the source of every derived secret below. The user keeps it offline, on paper or metal. |
| `account_secret` | client only, `chrome.storage.local` on each device | `HKDF(ikm = vk, salt = "", info = "pm/account-secret/v1", L = 32)`. Mixed into the OPAQUE input so the password alone never permits an offline guess. Never sent to the server. |
| `opaque_input` | client only, transient | `base64url_nopad(account_secret) ‖ password`. The encoded secret is always 43 characters, so the concatenation is unambiguous. Passed to OPAQUE as its password string. |
| `ek_pw` | client only, during unlock | OPAQUE export_key from `opaque_input`. Stable until the password or `account_secret` changes. |
| `KEK` | client only, transient | `HKDF(ikm = ek_pw, salt = "", info = "pm/vk-wrap/v1", L = 32)` |
| `wrapped_vk` | server | `nonce(24) ‖ AEAD(KEK, nonce, vk, ad = "pm/vk/v1" ‖ user_id)` |
| `recovery_token` | client only, transient | `HKDF(ikm = vk, salt = "", info = "pm/recovery-auth/v1", L = 32)`. Proves possession of the mnemonic during recovery. |
| `recovery_hash` | server | `SHA-256(recovery_token)` |

`account_secret` is stored unencrypted in `chrome.storage.local`, because unlock needs it before anything can be decrypted. On its own it unlocks nothing: the password is still required, and every password guess still goes through the server.

No PIN. sahi-chap needs a per-operation PIN because each signature is a legal act; a vault unlock is one act per session, so the master password alone gates it. A device-local quick-unlock PIN is reserved for v2.

### Per item

```
item_plain   = { name, username, password, urls: [origin, ...], notes, updated_at }   (JSON)
item_blob    = nonce(24) ‖ AEAD(vk, nonce, item_plain, ad = "pm/item/v1" ‖ user_id ‖ item_id)
```

Items are encrypted individually, not as one vault blob, so sync and conflicts are per item.

### Per server

OPAQUE server setup (OPRF seed, AKE keys) in KMS, separate from the database. Nothing else; the server signs nothing.

### Server-stored user record

```
user_id
opaque_record
recovery_hash
wrapped_vk
created_at
```

Items table: `item_id, user_id, version, blob, deleted, server_seq`. `server_seq` is a per-user monotonic counter bumped on every write; it is the sync cursor.

---

## 4. Flows

All cryptography runs in the client. The server receives OPAQUE messages, ciphertexts, `recovery_hash`, and `recovery_token` during recovery only.

### 4.1 Registration

Runs in a full extension tab opened with `chrome.tabs.create`, never in the popup. A popup closes as soon as it loses focus, so a user who clicks away to find a pen would lose `vk` and restart with a different mnemonic.

1. Client generates `vk`, derives `account_secret` and `recovery_token`, displays mnemonic with a warning to write it down offline and never store it in notes, screenshots, or cloud storage. User confirms backup by re-entering 3 random words. The words are then cleared from memory; the mnemonic is never written to any storage.
2. OPAQUE registration with `opaque_input` → server stores `opaque_record`; client holds `ek_pw`.
3. Client computes `KEK`, `wrapped_vk`, `recovery_hash`. Sends `wrapped_vk` and `recovery_hash`. Server stores both in one transaction.
4. Client stores `account_secret` in `chrome.storage.local` and is now unlocked (Section 4.2 step 5).

### 4.2 Unlock

1. Client reads `account_secret` from `chrome.storage.local`. If it is absent, this is a new device: run Section 4.3 first.
2. OPAQUE login with `opaque_input` → `ek_pw`. Server issues a bearer session token.
3. Client fetches `wrapped_vk`, computes `KEK`, unwraps `vk`. Zeros `ek_pw`, `KEK`, `opaque_input`.
4. Lockout: server counts OPAQUE KE1 initiations per user (not failures, which the server cannot see): 10 in 15 min → 15 min lock, 20 → 1 h. Returns generic failure.
5. `vk` and the session token go into `chrome.storage.session` (memory-only, cleared on browser exit, `accessLevel: TRUSTED_CONTEXTS`). Client runs an initial sync.

Unlock requires the server. Offline unlock would need a device-local Argon2id cache of `vk`, which is an offline-attackable blob; deferred to v2 as an explicit opt-in.

### 4.3 New device

A browser without `account_secret` in local storage (new install, cleared profile, reinstalled extension) obtains it once, by either:

- **Copy from a signed-in device.** Settings shows `account_secret` as base64url text; the user pastes it into the new device. Preferred, because the secret alone decrypts nothing.
- **Mnemonic.** User enters the 24 words; the client derives `vk`, then `account_secret`, and zeros `vk`. Only when no signed-in device is available, because the mnemonic is the whole vault key.

The client then runs a normal unlock (Section 4.2). A wrong secret fails exactly like a wrong password and counts toward the lockout. On success the client stores `account_secret`; every later unlock on that device needs only the password.

### 4.4 Lock

Clear `chrome.storage.session`. Triggered by: user action, `chrome.alarms` idle timer (default 15 min, configurable), browser exit (automatic). Locked state holds only the ciphertext cache and `account_secret` in `chrome.storage.local`.

### 4.5 Sync

Server is the source of truth for ciphertext; it never merges.

- **Pull:** `GET /items?since=<server_seq>` returns every item with a higher `server_seq`, tombstones included. Client decrypts, replaces local copies, stores the new cursor.
- **Push:** `PUT /items/{item_id}` with `{ version, blob }`. Server accepts only if `version == stored.version + 1` (or `version == 1` for a new id), stores, bumps `server_seq`. Otherwise `409` with the current `{ version, blob }`.
- **Conflict:** on `409` the client decrypts both, keeps the one with the later `updated_at`, re-encrypts with `version = current + 1`, retries once. The losing version is kept locally as a "previous value" the user can restore. No write is silently dropped.
- **Delete:** `PUT` with `deleted: true` and an empty blob. Tombstones are kept for 90 days.

Pull before every push. Pull on unlock, on `chrome.alarms` every 5 min while unlocked, and after every local write.

### 4.6 Autofill

1. Content script on every page detects login forms (`input[type=password]` plus its nearest username field). It injects nothing until the user clicks the extension's icon in the field or the toolbar.
2. Content script sends `{ origin }` to the service worker. `origin` is `scheme://host:port`, exact.
3. Service worker, if unlocked, returns `{ item_id, name, username }` for items whose `urls` contain that exact origin. Never the password.
4. User picks an entry in the extension UI. Only then does the service worker send the password to the content script, which fills the two fields and dispatches `input` events.

Exact-origin matching is the phishing defence. Subdomain and eTLD+1 matching are v2, opt-in per item.

### 4.7 Password generator

`crypto.getRandomValues` with rejection sampling over the chosen alphabet. Default 20 characters, all classes. Runs in the popup; nothing to specify.

### 4.8 Master password change

1. Unlocked, so `vk` is in session storage and `account_secret` in local storage.
2. OPAQUE registration with the new password and the same `account_secret` → `ek_pw_new`. Compute `KEK_new`, re-wrap `vk`.
3. Send new `opaque_record` and `wrapped_vk`; server replaces both atomically and invalidates all other sessions.

Items untouched: `vk` did not change. Other devices keep working with the new password, because their `account_secret` is unchanged.

### 4.9 Recovery (master password forgotten)

1. User enters mnemonic → `vk` → `account_secret`, `recovery_token`.
2. Client sends `{ user_id, recovery_token }`. Server compares `SHA-256(recovery_token)` with `recovery_hash` in constant time.
3. OPAQUE registration with the new password and the same `account_secret` → `ek_pw`. Re-wrap `vk`.
4. Server replaces `opaque_record` and `wrapped_vk`, invalidates all sessions, logs a recovery event. Client stores `account_secret`.

Vault, `account_secret`, and `recovery_hash` unchanged; other devices need only the new password. Rate limit: 5 recovery attempts per user per hour.

### 4.10 Vault key rotation (mnemonic leaked)

Unlocked only, and the user re-enters the master password.

1. Client generates `vk_new`, derives `account_secret_new` and `recovery_token_new`, shows the new mnemonic.
2. Client pulls, then re-encrypts every item under `vk_new` with `version + 1`.
3. OPAQUE registration with `account_secret_new` and the password → `ek_pw_new` → `KEK_new` → `wrapped_vk_new`.
4. Client sends everything in one request: items, `opaque_record`, `wrapped_vk`, `recovery_hash`. Server applies it in one transaction, rejects the whole request on any item version mismatch (client pulls and retries), and invalidates all other sessions.
5. Client stores `account_secret_new`.

Atomic on purpose: a partial rotation would leave items encrypted under a key that no stored `wrapped_vk` can produce. Other devices hold a stale `account_secret` and go through Section 4.3 again. Vaults are small, so one request is enough; chunked rotation is reserved for v2.

### 4.11 Show recovery phrase

For a user who lost the paper or wants to check it. Runs in a full extension tab, like registration.

1. Unlocked only, so `vk` is in session storage.
2. User re-enters the master password. Client runs an OPAQUE login with `opaque_input`; success proves the password. This counts toward the lockout like any login, so someone at an unlocked computer cannot try passwords here faster than anywhere else.
3. Client computes `BIP39.encode(vk)` and displays the 24 words with the same offline-storage warning as registration. No copy button: clipboard managers keep history.
4. Words are cleared from memory when the tab closes or after 60 seconds, whichever comes first.

---

## 5. Extension architecture (Chrome MV3)

| Context | Holds | Does |
|---|---|---|
| Popup | `opaque_input`, `ek_pw`, `KEK` transiently | Unlock, vault list, autofill picker, generator. Runs the whole unlock, including OPAQUE and Argon2id (WASM), so a service-worker kill mid-Argon2 cannot happen. Hands `vk` to session storage, then zeros everything. |
| Extension page (full tab) | `vk`, mnemonic words transiently | Every flow where the user reads or types the mnemonic: registration, recovery, new device via mnemonic, show recovery phrase. Also settings. A tab survives focus loss; a popup does not. |
| Service worker | nothing in variables | Reads `vk` from `chrome.storage.session` on each request. Sync, item encrypt/decrypt, autofill matching, lock alarm. May be killed and restarted at any time; all state is in storage. |
| Content script | nothing | Form detection, fill on instruction. Isolated world; no access to `vk` or `account_secret`. |
| `chrome.storage.session` | `vk`, session token, cursor | Memory-only. Cleared on lock and on browser exit. |
| `chrome.storage.local` | item ciphertext cache, `account_secret`, settings | Survives restart. Useless without the password (Section 3). |

Message passing between contexts uses `chrome.runtime.sendMessage`. The service worker validates `sender.id` equals the extension's own id on every message, and the autofill reply path validates `sender.tab` and `sender.origin`.

Permissions: `storage`, `alarms`, `activeTab`, `scripting`; `host_permissions` for the API origin only. Content script registered for `<all_urls>` but inert until clicked.

---

## 6. Message authentication

| Where | Mechanism |
|---|---|
| Transport | TLS 1.3 with hybrid X25519MLKEM768 |
| Session requests | Bearer token over that TLS |
| `wrapped_vk`, item blobs | AEAD tag with `user_id` (and `item_id`) as associated data |
| Recovery | `recovery_token` checked against its stored SHA-256 hash, constant time |
| Sync ordering | Server-side `version` check, `server_seq` cursor |

---

## 7. Operational requirements

- TLS 1.3 with X25519MLKEM768 offered and preferred at whatever terminates TLS: the server itself via `rustls`, or a proxy or CDN in front of it. Verify the negotiated group from a real Chrome client after every infrastructure change.
- OPAQUE server setup in KMS, backed up like a CA key: losing it makes every `wrapped_vk` undecryptable and forces every user through mnemonic recovery.
- KE1 counters incremented atomically.
- All OPAQUE failures identical in timing and message.
- Recovery hash compared in constant time.
- Item blobs capped at 64 KiB; vault capped at 10,000 items per user. The rotation request in Section 4.10 is bounded by these caps.
- Tombstone purge after 90 days.

---

## 8. Reserved for later versions

- Device pairing: the new device shows a code, a signed-in device approves it and sends `account_secret` encrypted to the new device through the server. Replaces copy-paste in Section 4.3.
- Hybrid post-quantum OPAQUE key exchange (`opaque-ke`'s ML-KEM mode) once `@serenity-kit/opaque` supports it. Closes the server-impersonation gap in Section 1.
- A post-quantum aPAKE (CPaceOQUAKE+, draft-vos-cfrg-pqpake) once it is an RFC with audited Rust and TypeScript implementations, and only if it provides an export-key equivalent.
- Chunked vault key rotation with per-item key ids, if vaults outgrow single-request rotation.
- Offline unlock via device-local Argon2id cache (opt-in).
- Device-local quick-unlock PIN.
- Subdomain / eTLD+1 URL matching.
- TOTP, secure notes, cards, attachments.
- Sharing via per-item keys wrapped to recipients' public keys (needs a post-quantum KEM such as ML-KEM).
- Firefox (MV3 differences in `storage.session`), mobile.
- WebAuthn PRF as an alternative to the master password.

---

## 9. Why these choices

- **Items encrypted individually under `vk`:** per-item sync and conflicts; a one-blob vault makes every concurrent edit a whole-vault conflict.
- **`vk` directly as the item key, no per-item keys:** per-item keys only pay off for sharing, which is v2.
- **OPAQUE, so no salted hash and no client-side KDF of the vault key from the password:** the server holds nothing offline-attackable, unlike the standard "PBKDF2 the master password, store the verifier" design.
- **`account_secret` mixed into the OPAQUE input:** OPAQUE's OPRF is elliptic-curve, so a quantum attacker can recover a user's OPRF key from one login request and test passwords offline. A 256-bit secret in the input makes that search infeasible regardless of password strength, and also closes the classical "full server compromise plus weak password" gap. The cost is a one-time step per new device, the same trade-off as 1Password's Secret Key.
- **`account_secret` derived from `vk`:** the mnemonic already covers it, so the user still backs up exactly one thing.
- **Recovery by hashed token, not a signature:** hashes are quantum-safe and the token cannot be reversed to `vk`. It removes Ed25519 from the project entirely. The server sees the token during recovery, which lets it do nothing a malicious server could not already do.
- **OPAQUE kept despite the quantum gap:** no post-quantum aPAKE is standardised, and the hybrid draft has neither audited libraries nor an export-key equivalent. OPAQUE plus `account_secret` reaches the same confidentiality with standardised parts.
- **Atomic vault key rotation:** a half-finished rotation would strand items under a key nobody can unwrap.
- **Version check on the server, merge on the client:** the server cannot merge ciphertext, and a version check is the smallest thing that guarantees no lost write.
- **Unlock in the popup, not the service worker:** MV3 service workers are killed after 30 s idle; Argon2id at memory-constrained settings takes about 1 s in WASM, which is fine, but a kill mid-OPAQUE leaves half-state. The popup lives as long as the user looks at it.
- **Mnemonic never stored:** it is the whole vault key. Inside the vault it would be locked away with everything else when the password is lost; in `chrome.storage.local` it would sit in plaintext on disk. The extension can always regenerate it from `vk` while unlocked (Section 4.11), so there is nothing to store.
- **Mnemonic flows in a full tab:** a popup closes on focus loss, which during registration silently replaces the mnemonic the user is writing down.
- **No offline unlock in v1:** every offline design stores something Argon2id-attackable on the device. Making that an explicit opt-in later is better than shipping it silently.

---

## 10. Technology stack

| Layer | Choice |
|---|---|
| Server | Rust, Axum, Tokio, `sqlx` + PostgreSQL, `rustls` with X25519MLKEM768 |
| Extension | Vite + `@crxjs/vite-plugin` + React + TypeScript, Manifest V3 |
| Client SDK | TypeScript package, shared by the extension and any future web client |

### Cryptography libraries

Rust: `opaque-ke` 4.0 (pinned to the version `@serenity-kit/opaque` is built from), `sha2` and `subtle` (recovery hash check), `rustls` with a crypto provider that supports X25519MLKEM768, `zeroize`, `thiserror`, `tracing`.

TypeScript: `@serenity-kit/opaque` 1.1.0, `@noble/ciphers`, `@noble/hashes`, `@scure/bip39`.

### Cross-language constraints

1. **OPAQUE suite must match exactly.** Proven in sahi-chap: ristretto255, `TripleDh<Ristretto255, Sha512>`, base64url-no-pad, server `Ksf = Identity`, client picks Argon2id `memory-constrained`. Copy the spike as the first integration test. `opaque_input` is built entirely on the client; the server never sees it.
2. **The server never decrypts anything.** Rust code treats `wrapped_vk`, item blobs, and `recovery_token` as opaque bytes. No shared canonical encoding and no test vectors: OPAQUE is the only cross-language protocol.

### Client code rule

All key material lives in `packages/sdk` with the surface `register`, `unlock`, `importAccountSecret`, `exportAccountSecret`, `changePassword`, `recover`, `revealMnemonic`, `rotateVaultKey`, `encryptItem`, `decryptItem`. React components and the service worker call these and never touch `ek_pw`, `KEK`, `opaque_input`, or raw `vk` bytes outside a `withVaultKey(fn)` scope that zeros afterwards.

---

## 11. Repository layout

```
password-manager/
  Cargo.toml              cargo workspace
  package.json            pnpm workspace root
  pnpm-workspace.yaml     packages: apps/*, packages/*
  justfile                dev, test, migrate
  crates/
    pm-server/            Axum + sqlx: OPAQUE, sessions, lockout, items, recovery
  apps/
    extension/            Vite + CRXJS: popup, service worker, content script
  packages/
    sdk/                  TS: OPAQUE client, vk/mnemonic, account secret, wrap, item crypto, recovery token
  migrations/             sqlx migrations
  docker-compose.yml      postgres for local dev
  README.md               this file
```

### CI

1. `cargo test --workspace`
2. `pnpm test`
3. Postgres + `pm-server`, then: OPAQUE round trip, register → unlock → put item → new device via account secret → pull from a second session → conflict → recover → rotate.

Job 3 is the gate.

---

## 12. Build order

0. Copy the OPAQUE spike from sahi-chap (server binary + TS driver). Passes on day one.
1. `packages/sdk` crypto: `vk`, mnemonic, `account_secret` and `opaque_input`, wrap/unwrap, `encryptItem`/`decryptItem`, recovery token. Unit tests with fixed keys.
2. `pm-server`: OPAQUE register/unlock, KE1 lockout, bearer sessions, `wrapped_vk` + `recovery_hash` storage. Hybrid post-quantum TLS from the first endpoint. Spike becomes the integration test.
3. Items endpoints with `version` and `server_seq`. Integration test for the conflict path.
4. `apps/extension`: full-tab page for registration and new-device setup, popup for unlock/lock, vault list, add/edit/delete, generator, sync.
5. Content script + autofill.
6. Password change, recovery, show recovery phrase, vault key rotation.
