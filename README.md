# Password Manager

**Post-quantum by design.** Nothing stolen from the server or recorded on the wire today becomes readable with a future quantum computer: vault encryption is symmetric with 256-bit keys, transport uses hybrid ML-KEM TLS, and a device-held account secret closes the elliptic-curve gap in OPAQUE. Details in Section 2.1.

Zero-knowledge vault: the server stores only ciphertext and OPAQUE records, the browser extension holds the only key. This README is the project specification: Sections 1–9 define the protocol, Sections 10–12 define the implementation. Keep them in sync.

**Scope for v1:** registration, unlock, lock, new-device setup (Chrome-synced setup key, device pairing, paste, mnemonic), vault items (logins only), sync across devices, autofill on click, password generator, master-password change, mnemonic recovery, recovery phrase display, vault key rotation. Out of scope: offline unlock, sharing between users, organisations, TOTP, attachments, non-Chrome browsers, mobile.

---

## 1. Goals and threat model

### Goals

1. The server cannot read any vault item, ever. Not with the database, not with the OPAQUE server keys, not with both, not with a quantum computer, and not when the master password is weak.
2. A stolen database or recorded traffic reveals no passwords, no vault keys, and nothing that permits an offline guess at the master password, even to an attacker with a quantum computer.
3. Autofill only ever offers credentials for the site the page is on: the same registrable domain (public suffix list) and the same scheme.
4. Master password can change without re-encrypting the vault.
5. Vault is recoverable from a 24-word mnemonic alone.
6. Two devices editing the same vault never silently lose a write.

### Threats defended against

- Database compromise, including OPAQUE records and all ciphertext.
- Full server compromise: database plus OPAQUE server keys.
- Malicious or compromised server operator.
- A future quantum computer applied to stolen data, recorded traffic, or the OPAQUE server's responses ("harvest now, decrypt later").
- Stolen session token. It yields ciphertext and can delete items, which stay restorable from trash for 90 days. It cannot change the password, `wrapped_vk`, or the vault key: those need a fresh OPAQUE login (Section 4).
- Phishing pages that imitate a login form on a look-alike origin.
- Page scripts attempting to read what the extension injects.

### Threats NOT defended against

- Compromised browser, OS, or another extension with debugging privileges. No vault survives a keylogger.
- Stolen device plus a weak master password. The device holds `account_secret`, so the thief needs only the password. Classically every guess still goes through the server and its throttle. An attacker who also has a quantum computer can recover the per-user OPRF key from one login request and then guess offline at Argon2id speed.
- Quantum attacker impersonating the server inside the OPAQUE key exchange (3DH on ristretto255). They learn neither the password nor `account_secret`, and cannot forge `wrapped_vk` or items, which the client would reject. TLS (Section 7) is the outer defence. Closed by a hybrid ML-KEM key exchange once the TypeScript OPAQUE library supports one (Section 8).
- Browser memory forensics while unlocked.
- A malicious server withholding items, or showing a freshly set-up device an old copy of an item. It cannot forge or read items, and a device that has already seen a newer version rejects the old one (Section 3).
- Setup-key sync, when the user leaves it on (Section 4.3): Google holds `account_secret` too, so an attacker with both our database and the user's Chrome sync data is back to guessing the password offline. Users who want the full guarantee turn it off.

---

## 2. Primitives

OPAQUE (RFC 9807, ristretto255-SHA512, Argon2id KSF), HKDF-SHA256, XChaCha20-Poly1305, SHA-256, BIP39 24 words. No signatures and no canonical JSON: nothing in this system is signed.

Transport: TLS 1.3 with the hybrid X25519MLKEM768 key exchange.

Device pairing: X-Wing hybrid KEM (ML-KEM-768 + X25519).

All HKDF `info` strings and AEAD associated data are prefixed with `pm/` and versioned.

### 2.1 Quantum resistance

| Component | Primitive | Against a quantum computer |
|---|---|---|
| Item and `vk` encryption | XChaCha20-Poly1305, 256-bit keys | Safe. Grover's algorithm leaves about 128-bit security. |
| Key derivation, hashing | HKDF-SHA256, SHA-256 | Safe. |
| Password stretching | Argon2id | Safe. |
| Recovery proof | SHA-256 of an HKDF-derived token | Safe. |
| Transport | TLS 1.3, X25519MLKEM768 | Safe while either half of the hybrid holds. Required by Section 7. |
| Device pairing | X-Wing, SHA-256 commitments | Safe while either half of the hybrid holds. The pairing code relies only on hashes. |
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
| `account_secret` | client only, `chrome.storage.local` on each device, plus `chrome.storage.sync` if setup-key sync is on | `HKDF(ikm = vk, salt = "", info = "pm/account-secret/v1", L = 32)`. Shown to users as the "setup key". Mixed into the OPAQUE input so the password alone never permits an offline guess. Never sent to the server unencrypted. |
| `opaque_input` | client only, transient | `base64url_nopad(account_secret) ‖ NFKC(password)`. The encoded secret is always 43 characters, so the concatenation is unambiguous. NFKC normalisation makes the same password typed on different systems produce the same bytes. Passed to OPAQUE as its password string. |
| `ek_pw` | client only, during unlock | OPAQUE export_key from `opaque_input`. Stable until the password or `account_secret` changes. |
| `KEK` | client only, transient | `HKDF(ikm = ek_pw, salt = "", info = "pm/vk-wrap/v1", L = 32)` |
| `wrapped_vk` | server | `nonce(24) ‖ AEAD(KEK, nonce, vk, ad = "pm/vk/v1" ‖ user_id)` |
| `recovery_token` | client only, transient | `HKDF(ikm = vk, salt = "", info = "pm/recovery-auth/v1/" ‖ u32_be(recovery_epoch), L = 32)`. Proves possession of the mnemonic during recovery. Changes every time it is used (Section 4.9), so a token seen once in a log or proxy is useless afterwards. |
| `recovery_hash` | server | `SHA-256(recovery_token)` for the current `recovery_epoch` |

`account_secret` is stored unencrypted in `chrome.storage.local`, because unlock needs it before anything can be decrypted. On its own it unlocks nothing: the password is still required, and every password guess still goes through the server.

No PIN. A vault unlock is one act per session, so the master password alone gates it, unless the user turns on "Stay unlocked on this device" (Section 4.4.1). A device-local quick-unlock PIN is reserved for v2.

### Per item

```
item_plain   = { name, username, password, urls: [origin, ...], notes, updated_at }   (JSON)
item_blob    = nonce(24) ‖ AEAD(vk, nonce, item_plain, ad = "pm/item/v1" ‖ user_id ‖ item_id ‖ u64_be(version))
```

Items are encrypted individually, not as one vault blob, so sync and conflicts are per item. `user_id` and `item_id` are 16-byte UUIDv4, both generated by the client (`user_id` at registration, because `wrapped_vk` needs it before the account exists), so the associated data has fixed-length fields and is unambiguous. Every write re-encrypts under the new `version`; a blob replayed under a different version fails to decrypt. The client remembers the highest version it has seen per item and rejects anything lower.

### Per server

OPAQUE server setup (OPRF seed, AKE keys) in KMS, separate from the database. Nothing else; the server signs nothing. Rotated without users noticing, as in Section 4.12.

### Server-stored user record

```
user_id          16-byte UUIDv4, client-generated at registration; the primary key rejects a duplicate
email            lowercased; the OPAQUE credential identifier and the login name
opaque_record
wrapped_vk
vk_epoch         bumped on every vault key rotation
recovery_hash
recovery_epoch   bumped on every recovery
created_at
```

`POST /prelogin { email }` returns `{ vk_epoch, recovery_epoch }`. Unknown emails get `{ 0, 0 }`, so the endpoint reveals only that an account has been rotated or recovered at least once.

Items table: `item_id, user_id, version, blob, deleted, server_seq`. `server_seq` is a per-user monotonic counter bumped on every write; it is the sync cursor.

Sessions: random 32-byte bearer tokens, stored as SHA-256, expiring 24 h after login.

Device keys table: `token_hash, user_id, key, last_used`. One row per browser with "Stay unlocked" on (Section 4.4.1): a random 32-byte key, found by the SHA-256 of a random 32-byte device token. Deleted on lock, when the setting is turned off, or after 30 days unused.

Pairings table: `pair_id, user_id, commit, n_o, pk, n_n, ct, box, created_at`. Opaque bytes to the server; rows are deleted on delivery or after 10 minutes.

---

## 4. Flows

All cryptography runs in the client. The server receives OPAQUE messages, ciphertexts, pairing messages it cannot open, `recovery_hash`, and `recovery_token` during recovery only.

**Re-authenticated requests.** Password change (4.8) and vault key rotation (4.10) are not accepted on a bearer token alone. The client starts an OPAQUE login with the current password, and the final request carries the login's KE3 together with the change. The server applies the change only if KE3 verifies, in the same transaction. A stolen session token therefore cannot replace `opaque_record` or `wrapped_vk`.

**Login throttling.** The server counts OPAQUE KE1 initiations per email, known or not (not failures, which the server cannot see). After 10 in 15 minutes, each further KE1 is refused with `429` and a `Retry-After` that doubles per attempt, up to 5 minutes. No per-IP counting: spraying one password across many emails still needs each user's `account_secret`, so it adds no protection, and it misfires behind shared IPs (offices, carrier NAT). Floods are the proxy's job (nginx `limit_req` on the auth endpoints). Delays rather than hard locks, so someone who knows a user's email cannot lock them out for hours. Online guessing without the device's `account_secret` is a 256-bit search anyway; the throttle only matters for a stolen device.

### 4.1 Registration

Runs in a full extension tab opened with `chrome.tabs.create`, never in the popup. A popup closes as soon as it loses focus, so a user who clicks away to find a pen would lose `vk` and restart with a different mnemonic.

1. User enters email and master password. Client generates `vk` and a random `user_id`, derives `account_secret` and `recovery_token` (epoch 0), displays mnemonic with a warning to write it down offline and never store it in notes, screenshots, or cloud storage. User confirms backup by re-entering 3 random words. The words are then cleared from memory; the mnemonic is never written to any storage.
2. OPAQUE registration start with `opaque_input` and the email as credential identifier. Client finishes registration locally, which yields both `opaque_record` and `ek_pw`.
3. Client computes `KEK`, `wrapped_vk` (associated data includes `user_id`), `recovery_hash`, and sends `{ user_id, email, opaque_record, wrapped_vk, recovery_hash }` in one request. Server creates the user in one transaction, or nothing on failure.
4. Client stores `account_secret` with `vk_epoch = 0` in `chrome.storage.local`, and in `chrome.storage.sync` unless the user unticked "Sync setup key with Chrome" (shown ticked on this page, with one line on what it means). Client is now unlocked (Section 4.2 step 4).

### 4.2 Unlock

1. Client reads `account_secret` and its `vk_epoch` from `chrome.storage.local`. If absent, this is a new device: run Section 4.3 first. Client calls `/prelogin`; if the server's `vk_epoch` is higher, the vault key was rotated elsewhere: run Section 4.3 (which picks up a synced key silently, or tells the user why they need to set up again), instead of failing like a wrong password.
2. OPAQUE login with `opaque_input` → `ek_pw`. Server issues a bearer session token.
3. Client fetches `wrapped_vk`, computes `KEK`, unwraps `vk`. Zeros `ek_pw`, `KEK`, `opaque_input`.
4. `vk` and the session token go into `chrome.storage.session` (memory-only, cleared on browser exit, `accessLevel: TRUSTED_CONTEXTS`). Client runs an initial sync.

Unknown emails get a fake OPAQUE response (`opaque-ke` supports a missing record), so login fails the same way whether or not the account exists.

Unlock requires the server. Offline unlock would need a device-local Argon2id cache of `vk`, which is an offline-attackable blob; deferred to v2 as an explicit opt-in.

### 4.3 New device

A browser without a current `account_secret` in local storage (new install, cleared profile, reinstalled extension, vault key rotated elsewhere) obtains it once. The client tries these in order and offers the next only when the previous one is unavailable:

1. **Chrome sync.** If `chrome.storage.sync` holds a setup key whose `vk_epoch` matches `/prelogin`, copy it to local storage. The user sees only the email and password prompt.
2. **Device pairing** (Section 4.3.1). The user types a 6-digit code from the new device into a signed-in one.
3. **Paste.** Settings on a signed-in device shows the setup key as base64url text; the user pastes it into the new device.
4. **Mnemonic.** User enters the 24 words; the client derives `vk`, then `account_secret`, and zeros `vk`. Last resort, because the mnemonic is the whole vault key.

The client then runs a normal unlock (Section 4.2) with the user's email. A wrong secret fails exactly like a wrong password and counts toward the throttle. On success the client stores `account_secret` with the current `vk_epoch` (and in sync storage if that setting is on); every later unlock on that device needs only the password.

Setup-key sync is a setting, on by default. Turning it off removes the key from `chrome.storage.sync`; turning it on writes it there. It only works when the user is signed into Chrome with extension sync enabled; otherwise the client falls through to pairing.

#### 4.3.1 Device pairing

Runs in a full extension tab on the new device. The signed-in device must be unlocked. The server relays bytes it cannot read, and the code stops it from swapping in its own key.

1. **New device (N)** asks for the email, generates an X-Wing key pair `(pk, sk)` and a 32-byte nonce `n_n`, and sends `POST /pair/start { email, commit }` with `commit = SHA-256("pm/pair-commit/v1" ‖ pk ‖ n_n)`. It shows "Open the extension on a signed-in device". The server answers unknown emails the same way and never completes them.
2. **Signed-in device (O)** checks `GET /pair/pending` whenever its popup opens (N's screen says to open it). While unlocked, its service worker also checks every minute and shows a badge on the toolbar icon while a request waits. For a pending request it sends a fresh 32-byte nonce: `POST /pair/{id}/nonce { n_o }`.
3. **N** polls `GET /pair/{id}` (no session; the unguessable id is the capability) until `n_o` arrives, then reveals `POST /pair/{id}/reveal { pk, n_n }`, and displays `code = u32_be(SHA-256("pm/pair-code/v1" ‖ pk ‖ n_n ‖ n_o)[0..4]) mod 10^6` as six digits.
4. **O** checks `SHA-256("pm/pair-commit/v1" ‖ pk ‖ n_n) == commit`, shows "A new device wants to join" with a code input, and computes the same code. The user types the code from N. O handles one pairing at a time and checks the typed code only against it. One attempt: a wrong code cancels the pairing (`POST /pair/{id}/cancel`), and so does Not me.
5. **O** encapsulates: `(ct, ss) = XWing.encaps(pk)`, `k = HKDF(ikm = ss, salt = "", info = "pm/pair-key/v1" ‖ commit ‖ n_o, L = 32)`, `box = nonce(24) ‖ AEAD(k, nonce, account_secret ‖ u32_be(vk_epoch), ad = "pm/pair/v1" ‖ pair_id)`, and sends `POST /pair/{id}/deliver { ct, box }`.
6. **N** keeps polling `GET /pair/{id}`, which returns `ct` and `box` once and deletes the row; a 404 means cancelled or expired. N then decapsulates, derives `k`, opens `box`, zeros `sk` and `k`, and runs a normal unlock with the password.

Why a malicious server cannot win: N commits to `pk` and `n_n` before anyone sees `n_o`, and O picks `n_o` before seeing them. The server must fix its fake key before learning N's nonce, so it can only hope its code matches: one chance in a million per pairing, and it gets one try. Hashes and X-Wing are both quantum-safe, so recorded pairing traffic stays sealed.

Why typing instead of clicking Approve: a pairing started by an attacker shows its code on the attacker's screen, so the user has nothing to type and cannot approve it by reflex. Even a successful attacker gets only `account_secret`, which still needs the password and goes through the throttle.

Limits: 5 `/pair/start` per email per hour (counted in `pair_starts`, so unknown emails count too), plus the proxy's request-rate limit. Rows expire after 10 minutes.

### 4.4 Lock

Call `POST /logout` to revoke the session token (best effort; it also expires on its own), then clear `chrome.storage.session`. Triggered by: user action, `chrome.alarms` idle timer (default 15 min, configurable), browser exit (automatic). Locked state holds only the ciphertext cache and `account_secret` in `chrome.storage.local`.

**Sign out** on the "This device" row of Settings → Signed-in devices (shown even while locked) locks, then deletes the setup key here and in Chrome sync (otherwise sync would restore it), the local cache and the stay-unlocked key. Browsers already signed in keep their own copy. Signing back in needs the master password plus the setup key, the mnemonic or pairing (Section 4.3).

#### 4.4.1 Stay unlocked on this device

A setting, off by default, for users who prefer Proton Pass's behaviour of not asking for the password after Chrome restarts.

1. On unlock with the setting on, the client generates a random 32-byte `device_key` and a random 32-byte `device_token`, stores `token` and `nonce(24) ‖ AEAD(device_key, nonce, vk, ad = "pm/vk-device/v1" ‖ user_id)` in `chrome.storage.local`, and sends `POST /device-keys { token, key }` with its session. The server stores `SHA-256(token)`, `user_id` and `key`. The client zeros `device_key`.
2. When `chrome.storage.session` has no `vk` (after a restart, or a session that expired after 24 h), the client sends `POST /device-keys/open { token }`. The server returns `key`, a new session token and `user_id`, and updates `last_used`. The client decrypts `vk` and carries on as if unlocked.
3. Lock, or turning the setting off, sends `POST /device-keys/forget { token }` and deletes the local copy. With the setting on, the next password unlock saves a new pair. A `401` from `open` (forgotten, or unused for 30 days) deletes the local copy, so the password is asked for.
4. While it's on, the idle timer doesn't lock.

Neither half opens the vault alone: the server has `key` but never sees the encrypted `vk`, and the device has the encrypted `vk` but not `key`. The local copy is under a random key, not the password, so there is nothing to guess offline. The cost, shown next to the setting: anyone who can use the browser profile while the device key is valid can open the vault, as with Proton Pass without a PIN. Changing the master password, recovery, and vault key rotation must delete every device key for the user.

#### 4.4.2 Signed-in devices

Each install picks a random `device_id` once, and sends it with a name ("Google Chrome on Windows"; a mobile app sends its own) on `POST /login/finish`. Sessions and stay-unlocked keys store both; a key takes them from the session that enrolled it. `GET /devices` lists, for the caller's account, every device with an open session or a stay-unlocked key: `{device_id, name, last_used, current}`, newest first. `DELETE /devices/{device_id}` deletes that device's sessions and keys, so it needs the master password again. A locked device with neither isn't listed: it needs the password anyway. Settings shows the list with Sign out on every device but this one. Signing out of this browser also forgets its `device_id`, so the next account here doesn't share it.

### 4.5 Sync

Server is the source of truth for ciphertext; it never merges.

- **Pull:** `GET /items?since=<server_seq>` returns every item with a higher `server_seq`, tombstones included. Client decrypts, replaces local copies, stores the new cursor. A blob that fails to decrypt, or carries a lower version than the client has seen, is rejected: the client keeps its local copy and pushes it back as the next version.
- **Push:** `PUT /items/{item_id}` with `{ version, blob, deleted }`. Server accepts only if `version == stored.version + 1` (or `version == 1` for a new id), stores, bumps `server_seq`. Otherwise `409` with the current `{ version, blob }`.
- **Conflict:** on `409` the client decrypts both, keeps the one with the later `updated_at`, re-encrypts with `version = current + 1`, and pushes again. It repeats pull, merge, push until the push succeeds. The losing version is kept locally as a "previous value" the user can restore. No write is silently dropped.
- **Delete:** `PUT` with `deleted: true` and the item re-encrypted under the new version, so the blob is kept. Deleted items show in a trash view and can be restored (a normal push with `deleted: false`) for 90 days, after which the server purges them.

Pull before every push, on unlock, and whenever the popup, the in-page list or the save prompt needs the vault, so there is no timer. The losing version of a conflict is kept in `chrome.storage.local`, encrypted under `vk` with the largest safe integer as its version (no item reaches it), one per item; the item pane offers Restore, which keeps the replaced value the same way, and Dismiss.

### 4.6 Autofill

1. Content script on every page detects login forms (`input[type=password]` plus its nearest username field) and draws a small icon in the field. It reads no field values, except when a login form is submitted (step 5).
2. When a login field gets focus or its icon is clicked, the content script asks the service worker for matches. The message carries no origin: the service worker takes it from `sender.origin` (`scheme://host:port`), which a page cannot forge. It answers only for the top-level frame (`sender.frameId === 0`).
3. Service worker, if unlocked, returns `{ item_id, name, username }` for items with a URL on the same site: same scheme and same registrable domain (eTLD+1 from the public suffix list, private suffixes included, so `a.github.io` and `b.github.io` are different sites). IP addresses and single-label hosts match only exactly. Exact-origin items are listed first. Never the password. Locked, it says so and the list offers to open the popup.
4. The list is drawn under the field in a closed shadow root. User picks an entry there, or in the popup. The page names only an `item_id`; the service worker checks again that the item is for `sender.origin`'s site, then sends the password to the content script in that same tab and frame, which fills the two fields and dispatches `input` events.

5. **Save prompt.** When a login form is submitted (a submit event, Enter in the password field, or its sign-in button), the content script sends that form's username and password to the service worker. If the vault is locked it is dropped. Otherwise the service worker compares it with the items for `sender.origin`: unchanged, it is dropped; new or with a changed password, it is kept as an offer in `chrome.storage.session` for 5 minutes, keyed by tab, and the tab is told only that an offer exists and for which username. The page shows "Save this login?" or "Update the saved password?" in a closed shadow root; Save makes the service worker write the item, Not now deletes the offer. The password is never sent back to the page. On a two-page sign-in (username first, as Google and Microsoft do), submitting the first page sends only its username, kept for that tab for 5 minutes and used when the same site's password page is submitted without one.

6. **Suggested password on sign-up.** A password field for a new password (`autocomplete="new-password"`, a name like `new` or `confirm`, or the last two of a form's password fields) gets the icon instead of the username field. Its list offers "Use a strong password" with a 20-character password from Section 4.7, generated by the service worker only while unlocked, so it can always be saved. Picking it fills that field and its confirm field. The service worker keeps it as an offer (step 5) without showing it: the form's submit shows it with the final username, or the next page load in that tab does, so a password the site now has is not lost.

Same-site matching on the browser-reported origin is the phishing defence: a look-alike domain is a different registrable domain and gets nothing, and an https page never gets an http login. The cost is that any subdomain of a site can request that site's logins. Top-level frames only, because a hostile page can embed the real site in an invisible iframe and trick a click into filling it. Iframe filling is v2.

### 4.7 Password generator

`crypto.getRandomValues` with rejection sampling over the chosen alphabet. Default 20 characters, all classes. A password lacking one of the chosen classes (lowercase always) is drawn again, because some sites insist on one of each. Runs in the popup, and in the service worker for sign-up forms (Section 4.6).

### 4.8 Master password change

1. Unlocked, so `vk` is in session storage and `account_secret` in local storage. User enters the current and the new password.
2. OPAQUE registration with the new password and the same `account_secret` → `ek_pw_new`. Compute `KEK_new`, re-wrap `vk`.
3. Re-authenticated request (Section 4) with the current password, carrying the new `opaque_record` and `wrapped_vk`. `POST /password { login_id, ke3, opaque_record, wrapped_vk }` with the session token. Server verifies KE3 and that it is this session's user, then in one transaction replaces both, deletes all other sessions, and deletes every "Stay unlocked" device key (Section 4.4.1); this browser enrolls a new one if the setting is on.

Items untouched: `vk` did not change. Other devices keep working with the new password, because their `account_secret` is unchanged.

### 4.9 Recovery (master password forgotten)

Runs in a full extension tab.

1. User enters email, mnemonic, and a new password. Client calls `/prelogin` for `recovery_epoch` and `vk_epoch`, then derives `vk` → `account_secret`, `recovery_token` (current epoch), and `recovery_token_next` (epoch + 1).
2. `POST /recover/start { email, recovery_token }`. Server compares `SHA-256(recovery_token)` with `recovery_hash` in constant time and returns `{ user_id }`, which the new `wrapped_vk` is bound to; a browser recovering from the words alone doesn't know it. Wrong words and unknown emails both get `401`.
3. OPAQUE registration with the new password and the same `account_secret` → `opaque_record`, `ek_pw`. Re-wrap `vk`.
4. `POST /recover/finish { email, recovery_token, opaque_record, wrapped_vk, recovery_hash_next }`. Server checks the token again with the user row locked, then in one transaction replaces `opaque_record`, `wrapped_vk`, and `recovery_hash`, bumps `recovery_epoch`, deletes all sessions and "Stay unlocked" device keys, and logs a recovery event.
5. Client stores `account_secret` with `vk_epoch` (and in sync storage if that setting is on), then unlocks with the new password.

Vault and `account_secret` unchanged; other devices need only the new password. The token just sent is now dead, so a copy left in a proxy or log cannot be replayed. Rate limit: 10 requests per email per hour, counted in `recover_attempts` for known and unknown emails, so 5 recoveries.

### 4.10 Vault key rotation (mnemonic leaked)

Unlocked only, in a full extension tab, and the user re-enters the master password.

1. Client generates `vk_new`, derives `account_secret_new` and `recovery_token_new` (epoch 0), shows the new mnemonic with the same warning and 3-word confirmation as registration. `vk_new` stays in the tab's memory until step 5; nothing is stored yet.
2. Client pulls, then re-encrypts every item under `vk_new` with `version + 1`.
3. OPAQUE registration with `account_secret_new` and the password → `ek_pw_new` → `KEK_new` → `wrapped_vk_new`.
4. `POST /rotate`, a re-authenticated request (Section 4) with the current password and old `account_secret`, carrying everything: `login_id`, `ke3`, `items` (`item_id`, `version`, `blob` for every stored item, trash included), `opaque_record`, `wrapped_vk`, `recovery_hash`. It returns `{vk_epoch}`. Server applies it in one transaction with the user's row locked: bumps `vk_epoch`, resets `recovery_epoch` to 0, gives each item a new `server_seq` so other browsers pull them, keeps `updated_at` (the trash purge date), and deletes all other sessions and all device keys (Section 4.4.1). The item count must equal the stored count. On any item version mismatch it rejects the whole request; the client pulls and repeats from step 2 with the **same** `vk_new`, because the user has already written its mnemonic down.
5. Client stores `account_secret_new` with the new `vk_epoch`, in local storage and in sync storage if that setting is on.

Atomic on purpose: a partial rotation would leave items encrypted under a key that no stored `wrapped_vk` can produce. Other devices see the higher `vk_epoch` at their next unlock and go through Section 4.3 again; with setup-key sync on, that step is silent. With the caps in Section 7 the request is at most 40 MB (about 55 MB as base64 JSON; the route's body limit is 64 MiB), so one request is enough; chunked rotation is reserved for v2.

### 4.11 Show recovery phrase

For a user who lost the paper or wants to check it. Runs in a full extension tab, like registration.

1. Unlocked only, so `vk` is in session storage.
2. User re-enters the master password. Client runs an OPAQUE login with `opaque_input`; success proves the password. This counts toward the throttle like any login, so someone at an unlocked computer cannot try passwords here faster than anywhere else.
3. Client computes `BIP39.encode(vk)` and displays the 24 words with the same offline-storage warning as registration. No copy button: clipboard managers keep history.
4. Words are cleared from memory when the tab closes or after 60 seconds, whichever comes first.

### 4.12 OPAQUE server setup rotation

Every OPAQUE record is tied to the setup it was registered under: the client mixes a per-user key derived from the OPRF seed into its input, and the record authenticates the server's AKE public key. A new setup therefore cannot open existing records. Each user re-registers instead, silently, at their next login.

What a leaked setup gives an attacker, which is why rotation is not an emergency:

| Attacker has | Effect |
|---|---|
| Database only | Nothing: testing a password guess needs the OPRF key. |
| Database and OPRF seed | Nothing practical: each guess also needs the 256-bit `account_secret`, which only the user's devices hold (Section 3). Plain OPAQUE, and SRP with the database alone, would allow offline guessing here. |
| AKE private key | Can pose as the server in the handshake, but learns no password or key: the client never sends either, and a fake `wrapped_vk` doesn't decrypt under the real KEK. |

Rotation, once a setup needs replacing:

1. Generate a new setup and load it next to the old one; each has a version number. Add `setup_version` to the user record (it starts at 1 for everyone).
2. `/login/start` answers with the setup of that user's `setup_version`. Unknown emails get a fake record under the current setup.
3. After a successful login on an old version, the client immediately runs registration against the current setup with the same `opaque_input` (it has the password and `account_secret`), then `POST /register/rotate { registration_record }` with its session. The server replaces `opaque_record` and sets `setup_version` in one transaction. `wrapped_vk` is rewrapped under the new `export_key`'s KEK in the same request, since `export_key` changes with the record.
4. Master password change and recovery already re-register, so they move the user to the current setup too.
5. Retire the old setup once few users remain on it. Users who never log in again keep a record under the old setup, which the table above shows is harmless; if the old setup is retired before they return, they go through mnemonic recovery.

Nothing changes for the user: they log in as normal. Not built in v1; the `setup_version` column and `/register/rotate` are added when a setup first needs replacing.

### 4.13 Choosing a server (self-hosting)

Anyone can run the server and use the published extension with it. Each account lives on one server, chosen once.

1. Sign-up (Section 4.1) and setting up a browser (Section 4.3) have a server address field, collapsed under "Using your own server?". Empty means the official server.
2. The address must be `https://`, except `localhost` and `127.0.0.1` (plain `http`, for development; typed without a scheme they get `http`). It may include a path, for a server behind a reverse proxy at `/vault`. Before anything is sent, the client calls `GET /health` there.
3. The address is stored in the setup key next to `account_secret`, so setup-key sync carries it. A setup key without one means the official server. Pairing (Section 4.3.1) runs through the server, so the new device must be given the address first.
4. Settings shows the account's server, read-only. Moving to another server means a new account there and an import; changing the address in place would point at a different, empty vault.

A self-hosted server gets the same guarantees as the official one: it sees only ciphertext, OPAQUE messages and metadata (Section 1). Its operator also sees who uses it and when. Each server has its own OPAQUE setup (Section 3), so an account cannot be moved by copying rows between servers.

No extra permission is requested: the content script's `<all_urls>` match already lets extension pages reach any origin without CORS. If that match is ever narrowed, the client requests the chosen origin as an optional host permission at step 2.

One account per browser in v1. Several accounts on different servers at once, with a switcher in the popup, is reserved for later (Section 8).

---

## 5. Extension architecture (Chrome MV3)

| Context | Holds | Does |
|---|---|---|
| Popup | `opaque_input`, `ek_pw`, `KEK` transiently | Unlock, vault list, autofill picker, generator, approving a pairing request (Section 4.3.1). Runs the whole unlock, including OPAQUE and Argon2id (WASM), so a service-worker kill mid-Argon2 cannot happen. Hands `vk` to session storage, then zeros everything. |
| Extension page (full tab) | `vk`, mnemonic words transiently | Every flow where the user reads or types the mnemonic: registration, recovery, new device via mnemonic, vault key rotation, show recovery phrase. Also device pairing on the new device (holds the X-Wing `sk` while waiting), and settings. A tab survives focus loss; a popup does not. |
| Service worker | nothing in variables | Reads `vk` from `chrome.storage.session` on each request. Sync, item encrypt/decrypt, autofill matching, lock alarm. May be killed and restarted at any time; all state is in storage. |
| Content script | nothing | Form detection, in-field icon, fill on instruction, a submitted form's two fields for the save prompt. Isolated world; no access to `vk` or `account_secret`. |
| `chrome.storage.session` | `vk`, session token, cursor | Memory-only. Cleared on lock and on browser exit. |
| `chrome.storage.local` | item ciphertext cache, highest seen version per item, `account_secret` and its `vk_epoch`, email, settings; with "Stay unlocked" on, the device token and `vk` encrypted under the device key | Survives restart. Useless without the password (Section 3), or with "Stay unlocked" on, without the server's device key (Section 4.4.1). |
| `chrome.storage.sync` | `account_secret`, its `vk_epoch`, and email, if setup-key sync is on | Synced by Chrome to the user's other browsers. Nothing else goes here. |

Message passing between contexts uses `chrome.runtime.sendMessage`. The service worker validates `sender.id` equals the extension's own id on every message. For autofill it uses `sender.origin`, `sender.tab.id`, and `sender.frameId` from Chrome, never values from the message body (Section 4.6).

Permissions: `storage`, `alarms`; `host_permissions` for the official server only (a self-hosted one is reached through the content script's match; Section 4.13). One content script declared in the manifest for `<all_urls>`, needed for the in-field icon and the save prompt; it reads field values only when clicked or when a login form is submitted.

---

## 6. Message authentication

| Where | Mechanism |
|---|---|
| Transport | TLS 1.3 with hybrid X25519MLKEM768 |
| Session requests | Bearer token over that TLS |
| Password change, vault key rotation | Fresh OPAQUE login (KE3) in the same request, not the bearer token alone |
| `wrapped_vk`, item blobs | AEAD tag with `user_id` (and `item_id`) as associated data |
| Device pairing | Commit-then-reveal nonces and a 6-digit code typed by the user; X-Wing to N's key |
| Recovery | `recovery_token` checked against its stored SHA-256 hash, constant time; single use via `recovery_epoch` |
| Sync ordering | Server-side `version` check, `server_seq` cursor; `version` in the item AD so the client detects rollback |

---

## 7. Operational requirements

- TLS 1.3 with X25519MLKEM768 offered and preferred at the reverse proxy in front of the server: nginx built with OpenSSL 3.5 or newer (or BoringSSL/AWS-LC), or Caddy. Verify the negotiated group from a real Chrome client after every infrastructure change; a proxy built against an older library silently falls back to plain X25519.
- The server listens only on `127.0.0.1`, reachable by the proxy and nothing else. The proxy rate-limits requests to the auth endpoints per client (nginx `limit_req`).
- OPAQUE server setup in KMS, backed up like a CA key: losing it makes every `wrapped_vk` undecryptable and forces every user through mnemonic recovery. A leaked one is replaced by silent re-registration at each user's next login (Section 4.12).
- KE1 counters incremented atomically per email, for unknown emails too.
- All OPAQUE failures identical in timing and message; unknown emails answered with a fake record.
- Recovery hash compared in constant time.
- Item blobs capped at 8 KiB; vault capped at 5,000 items per user. The rotation request in Section 4.10 is bounded by these caps at 40 MB.
- Tombstone purge after 90 days.

---

## 8. Reserved for later versions

- Hybrid post-quantum OPAQUE key exchange (`opaque-ke`'s ML-KEM mode) once `@serenity-kit/opaque` supports it. Closes the server-impersonation gap in Section 1.
- A post-quantum aPAKE (CPaceOQUAKE+, draft-vos-cfrg-pqpake) once it is an RFC with audited Rust and TypeScript implementations, and only if it provides an export-key equivalent.
- Chunked vault key rotation with per-item key ids, if vaults outgrow single-request rotation.
- Offline unlock via device-local Argon2id cache (opt-in).
- Device-local quick-unlock PIN.
- Autofill inside iframes (needs a check that the frame is visible and same-site with the top page).
- TOTP, secure notes, cards, attachments.
- Sharing via per-item keys wrapped to recipients' public keys (needs a post-quantum KEM such as ML-KEM).
- Firefox (MV3 differences in `storage.session`), mobile.
- Several accounts at once, each on its own server, with a switcher in the popup (Section 4.13).
- WebAuthn PRF as an alternative to the master password.

---

## 9. Why these choices

- **Items encrypted individually under `vk`:** per-item sync and conflicts; a one-blob vault makes every concurrent edit a whole-vault conflict.
- **`vk` directly as the item key, no per-item keys:** per-item keys only pay off for sharing, which is v2.
- **OPAQUE, so no salted hash and no client-side KDF of the vault key from the password:** the server holds nothing offline-attackable, unlike the standard "PBKDF2 the master password, store the verifier" design.
- **`account_secret` mixed into the OPAQUE input:** OPAQUE's OPRF is elliptic-curve, so a quantum attacker can recover a user's OPRF key from one login request and test passwords offline. A 256-bit secret in the input makes that search infeasible regardless of password strength, and also closes the classical "full server compromise plus weak password" gap. The cost is a one-time step per new device, the same trade-off as 1Password's Secret Key. Proton and Bitwarden skip that step by deriving everything from the password, which leaves their databases open to offline guessing.
- **Setup-key sync on by default:** most users never see the new-device step. Google would need to be breached along with our server before the password is guessable offline, and users who don't accept that turn it off.
- **Pairing by typed code over X-Wing:** a 6-digit code is quick to type, the commit-then-reveal order makes it safe against a malicious server at one chance in a million, and X-Wing keeps recorded pairing traffic sealed against a quantum computer.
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
| Server | Rust, Axum, Tokio, `sqlx` + PostgreSQL, plain HTTP on `127.0.0.1` behind nginx terminating TLS with X25519MLKEM768 |
| Extension | Vite + `@crxjs/vite-plugin` + React + TypeScript, Manifest V3 |
| Client SDK | TypeScript package, shared by the extension and any future web client |

### Cryptography libraries

Rust: `opaque-ke` 4.0 (pinned to the version `@serenity-kit/opaque` is built from), `sha2` and `subtle` (recovery hash check), `rustls` (TLS to a remote database), `zeroize`, `thiserror`, `tracing`.

TypeScript: `@serenity-kit/opaque` 1.1.0, `@noble/ciphers`, `@noble/hashes`, `@scure/bip39`, `@noble/post-quantum` 0.8 (`ml_kem768_x25519`, i.e. X-Wing, for pairing only; its readme calls it auditable but claims no audit, so pin the version).

### Cross-language constraints

1. **OPAQUE suite must match exactly.** Proven by the step-0 spike (Section 12): ristretto255, `TripleDh<Ristretto255, Sha512>`, base64url-no-pad, server `Ksf = Identity`, client picks Argon2id `memory-constrained`. The spike becomes the first integration test. `opaque_input` is built entirely on the client; the server never sees it.
2. **The server never decrypts anything.** Rust code treats `wrapped_vk`, item blobs, and `recovery_token` as opaque bytes. No shared canonical encoding and no test vectors: OPAQUE is the only cross-language protocol.

### Client code rule

All key material lives in `packages/sdk` with the surface `register`, `unlock`, `importAccountSecret`, `exportAccountSecret`, `startPairing`, `approvePairing`, `changePassword`, `recover`, `revealMnemonic`, `rotateVaultKey`, `encryptItem`, `decryptItem`. React components and the service worker call these and never touch `ek_pw`, `KEK`, `opaque_input`, or raw `vk` bytes outside a `withVaultKey(fn)` scope that zeros afterwards.

---

## 11. Repository layout

```
password-manager/
  Cargo.toml              cargo workspace
  package.json            pnpm workspace root
  pnpm-workspace.yaml     packages: apps/*, packages/*
  justfile                dev, test, migrate
  crates/
    server/               Axum + sqlx: OPAQUE, sessions, throttling, items, recovery, pairing relay
  apps/
    extension/            Vite + CRXJS: popup, service worker, content script
  packages/
    sdk/                  TS: OPAQUE client, vk/mnemonic, account secret, wrap, item crypto, recovery token, pairing
  migrations/             sqlx migrations
  docker-compose.yml      postgres for local dev
  README.md               this file
```

### CI

1. `cargo test --workspace`
2. `pnpm test`
3. Postgres + `server`, then: OPAQUE round trip, register → unlock → put item → new device via pairing → pull from a second session → conflict → recover → rotate.

Job 3 is the gate.

---

## 12. Build order

0. OPAQUE spike: a Rust CLI for the server half and a TypeScript script that drives it through registration, login, and a wrong-password login. Proves `opaque-ke` and `@serenity-kit/opaque` agree on the wire and that `export_key` is stable, before anything else is built.
1. `packages/sdk` crypto: `vk`, mnemonic, `account_secret` and `opaque_input`, wrap/unwrap, `encryptItem`/`decryptItem`, recovery token. Unit tests with fixed keys.
2. `server`: OPAQUE register/unlock, `/prelogin`, KE1 throttling, bearer sessions, re-authenticated requests, `wrapped_vk` + `recovery_hash` storage. Hybrid post-quantum TLS at the proxy from the first deployment. Spike becomes the integration test.
3. Items endpoints with `version` and `server_seq`. Integration test for the conflict path.
4. `apps/extension`: full-tab page for registration and new-device setup (setup-key sync, paste, mnemonic), popup for unlock/lock, vault list, add/edit/delete, generator, sync.
5. Content script + autofill.
6. Device pairing: SDK, `/pair/*` relay endpoints, new-device tab, approval in the popup.
7. Password change, recovery, show recovery phrase, vault key rotation.
