# SIoT Implementation Roadmap

Granular, ordered task list derived from `SIoT_Design_Document.md`. Check items off as you go. Each phase should leave you with something runnable/testable before moving to the next.

---

## Phase 0 — Project Skeleton

### 0.1 Repo & tooling
- [x] Decide monorepo layout — kept the existing `backend/`, `frontend/`, `firmware/`, `extension/`; provisioning will live under `frontend/`
- [x] Set up root `package.json` workspaces (or separate repos, pick one) — **decided: neither.** One repo, `backend/` is a standalone npm package, frontend has no build step yet
- [ ] Add `.editorconfig`, shared `tsconfig.base.json`, ESLint + Prettier config — `.editorconfig` and `.prettierrc.json` done; ESLint deferred, `tsconfig.base.json` pointless while there's only one TS package
- [x] Set up `.env.example` for server (DB URL, Redis URL, ports)

### 0.2 Backend skeleton
- [x] `npm init` server package, add TypeScript, Fastify
- [x] Add `@fastify/type-provider-typebox` or zod for JSON schema validation — TypeBox
- [x] Create basic `server.ts` entrypoint with health-check route (`GET /health`) — `src/index.ts` + `src/app.ts`; health reports per-dependency status and 503s when degraded
- [x] Add PostgreSQL connection (pg or a lightweight query builder — decide, don't over-engineer with a full ORM yet) — raw `pg` with a thin wrapper
- [x] Add Redis connection (ioredis)
- [x] Write Docker Compose for local Postgres + Redis — Postgres on host port **5433** to avoid a native install already on 5432
- [x] Verify server boots and connects to both

### 0.3 Database schema (empty tables first)
- [x] `users` table: id, username, salt, login_key_hash, wrapped_vault_key, vault_version, created_at
- [x] `devices` table: device_id, owner_user_id, sign_pub, last_seq, created_at
- [x] `records` table: id, device_id, seq, nonce, ciphertext, sig, created_at
- [x] `vault_blobs` table (or column on users) for encrypted vault contents — separate table; `vault_version` stays on `users` only so the two can't drift
- [x] Write a migration tool setup (node-pg-migrate or similar) — first migration creates these tables

### 0.4 Frontend skeleton
> Deferred through Phases 1 and 2, then picked up once there was an API worth calling.
> The plain-HTML test console (`frontend/index.html`) **stays** — it is how the crypto
> primitives get exercised directly, and the backend still serves it in dev.

- [x] Scaffold React app (Vite) — lives in `frontend/app/`, with `vite.config.js` at
      `frontend/` (`root: 'app'`). One npm package, still no workspaces. The dev server
      runs HTTPS off the backend's own cert and proxies the API paths to `:3030`; that is
      not optional, since the session cookie is `Secure; SameSite=Strict` and a plaintext
      dev server drops it silently
- [x] Add routing (login, signup, dashboard placeholder pages) — a ~40 line
      `lib/router.jsx`, not React Router. Four screens: sign in, sign up, unlock, devices
- [x] Add a basic layout shell (nav, empty content area) — `TopBar` + `.page`; no nav
      links, because there is exactly one page until Phase 4 adds pairing
- [x] Confirm it can hit `GET /health` on the backend

> **The screen the plan did not anticipate: `Unlock`.** Which screen shows is decided by
> two independent facts, not one — is there a session (the cookie, survives a reload) and
> is the vault open (`kek` in memory, does not). Every refresh lands in the pair
> (session, locked), so it gets a real screen rather than a redirect to sign-in. It never
> calls `/login`: the password is checked by whether the derived `kek` opens the 60-byte
> blob, entirely client-side, and a wrong guess is a GCM failure the server never hears
> about.

### 0.5 Local HTTPS
- [x] Generate self-signed cert for local dev — `npm run gen-cert`; SANs cover `localhost` and every LAN IP, so a device can reach it by address and still validate. Also prints the SPKI pin for Phase 5.6
- [x] Configure Fastify to serve HTTPS locally — `TLS_ENABLED` defaults on; missing cert is a hard startup failure, never a silent downgrade
- [x] Confirm frontend dev server proxies to HTTPS backend without cert errors (or accept dev-only self-signed warning) — no proxy needed, the backend serves the test console itself; browsers warn once on the self-signed cert
- [x] Retire the plaintext HTTP spike path once this works — no HTTP listener at all, and `POST /button` is gone. The ESP32 spike sketch is now dead against this server, as intended
- [x] HSTS header, production only (not dev — it is host-scoped and would pin all of `localhost` to HTTPS)

---

## Phase 1 — Client-Side Crypto Primitives

> Lives in `frontend/lib/crypto/` as plain ESM — deliberately *not* in `backend/`, so the
> server cannot import the code that produces `kek`/`vault_key` even by accident. Tested with
> `node --test` from `frontend/` (`npm test`); Node's Web Crypto is the same API the browser
> exposes, so the tests exercise the exact modules the client loads. An import map in
> `index.html` resolves the bare `hash-wasm` specifier in the browser until Vite lands.

### 1.1 Argon2id in the browser
- [x] Pick a vetted Argon2id WASM library (e.g. `hash-wasm` or `argon2-browser`) — **`hash-wasm` 4.12.0**: MIT, reference Argon2 C compiled to WASM, WASM inlined as base64 (no second fetch, no build step), same package works in Node and browser. `argon2-browser` rejected — last release 2022
- [x] Write a thin wrapper function `deriveMasterKey(password, salt) -> 32B key` with the exact params (m=64MiB, t=3, p=1) — `lib/crypto/argon2.js`; params frozen in `ARGON2_PARAMS` and treated as a wire format, since changing one locks every existing user out
- [x] Unit test: same password+salt always produces same output; different salt produces different output — plus a pinned known-answer vector, so a silent param/library drift fails the suite

### 1.2 HKDF derivation
- [x] Implement `hkdfSha256(masterKey, info) -> 32B` using Web Crypto's `HKDF` support — empty HKDF salt, which RFC 5869 allows when the IKM is already uniform (it is: Argon2id output). The per-user randomness lives in the Argon2id salt one step up
- [x] Derive `login_key` with info=`"siot/auth/v1"`
- [x] Derive `kek` with info=`"siot/kek/v1"`
- [x] Unit test: `login_key` and `kek` are different even though derived from the same `master_key`
- [x] Added `deriveAccountKeys(password, salt)` — the whole path in one call, zeroing the master_key after use so no caller has to hold it

### 1.3 vault_key wrapping
- [x] Generate random `vault_key` (32B CSPRNG) at signup time only
- [x] Implement AES-256-GCM wrap/unwrap functions (`wrapKey(vault_key, kek)`, `unwrapKey(wrapped, kek)`) — named `wrapVaultKey`/`unwrapVaultKey`; blob is `iv(12) || ct(32) || tag(16)` = 60B, AAD `"siot/vault-key-wrap/v1"` (not bound to username, which must stay changeable). Random IV is safe here and only here — a `kek` wraps a handful of times ever, unlike a device emitting records forever (Section 7.2)
- [x] Unit test: wrap then unwrap round-trips correctly
- [x] Unit test: unwrap fails loudly with wrong `kek` — also on a tampered blob and on a same-`kek` blob carrying a foreign AAD

### 1.4 Salt & CSPRNG helpers
- [x] Helper to generate 128-bit CSPRNG salt at signup — `generateSalt()`; `lib/crypto/random.js` throws at import time if `getRandomValues` is missing rather than degrading
- [x] Confirm `crypto.getRandomValues` used everywhere random bytes are needed (never `Math.random`) — enforced by a test that greps `lib/` for `Math.random`, not just by review
- [x] `toBase64Url`/`fromBase64Url` in `lib/crypto/encoding.js` — needed before Phase 2 can put any of this on the wire

---

## Phase 2 — Signup & Login Flow

### 2.1 Signup — client
- [x] Signup form UI (username, password, confirm password) — a panel in the plain-HTML test console, not React; 0.4 is still deferred
- [x] On submit: generate salt, derive master_key/login_key/kek, generate vault_key, wrap it
- [x] POST `/signup` with `{ username, salt, login_key, wrapped_vault_key }`
- [x] Clear password from memory/variables as soon as derivation is done (don't hold it longer than needed) — inputs are cleared and every derived key is zeroed once the body is built. The password *string* itself cannot be wiped: JS strings are immutable and interned. That is a platform limit, not something to paper over

### 2.2 Signup — server
- [x] Route `POST /signup`: validate input shape (JSON schema) — fixed-length base64url patterns, so a wrong-sized blob is a 400 before any handler runs. Also flipped Fastify's Ajv to `removeAdditional: false` globally: silently *stripping* an unexpected field is the wrong default when the field might be key material
- [x] Check username uniqueness — via the unique index, not a pre-`SELECT`: a check-then-insert is a race two simultaneous signups both pass
- [x] Server-side Argon2id hash of `login_key` (separate salt, server-generated) — `@node-rs/argon2`, m=19 MiB/t=2/p=1, salt generated internally per hash. Lighter than the client's m=64 MiB deliberately: the input here is already a 256-bit HKDF output, so cost buys nothing against brute force, and this runs on every login attempt
- [x] Insert user row: username, salt, login_key_hash, wrapped_vault_key, vault_version=0 — username normalised to lowercase, ASCII-only charset so homoglyphs can't make two rows that look identical
- [x] Return success (no session yet — require explicit login) — 201 `{ username }`, echoing the normalised form. Duplicate → 409, which does leak that the name exists; unavoidable for any signup form that refuses duplicates, and 2.3 is where the enumeration defence actually lives

### 2.3 Salt lookup with anti-enumeration
- [x] Route `GET /salt?username=` on server — `cache-control: no-store`, since a cached decoy that later disagrees with a real salt leaks the moment the account is created
- [x] Real user → return stored salt
- [x] Unknown user → return `HMAC(server_secret, username)` truncated/formatted to look like a real salt — new required `SERVER_SECRET` env var (base64url, ≥32B, boot fails if short). Both branches run the same lookup *and* the same HMAC in the same order; the decoy is computed even when discarded, so no branch depends on existence
- [x] Test: response shape/timing is indistinguishable for real vs. fake usernames (at least structurally) (`backend/test/salt.test.ts`: status, body keys, salt length, content-length, content-type, cache-control and the set of header names compared; the decoy is stable per name; 100 interleaved timings are checked only loosely, since a strict timing assertion in a shared run is a flaky test rather than a property)

> Verified by hand first, and now by an automated test: `backend/` has a harness (`npm test`,
> `node --test` with `tsx`, the real app through `inject` against a disposable `siot_test`
> database). The note below is what the hand probe found.
> A throwaway probe over 200 interleaved requests found no difference: identical status,
> body keys, `content-length` (33), `cache-control`, and 16-byte salt, with p50 0.92 ms for
> both real and unknown names. Automating it needs a backend test harness that boots the app
> against a live Postgres — `backend/` has no test setup at all yet, and picking one is a
> decision for its own step rather than something to smuggle in here.

### 2.4 Login — client
- [x] Login form UI — another panel in the test console; 0.4 is still deferred
- [x] Fetch salt via `/salt`, derive login_key locally
- [x] POST `/login` with `{ username, login_key }`
- [x] On success, store session cookie (browser handles automatically via `HttpOnly`), keep `kek`/`vault_key` in memory only (never persisted to localStorage) — `kek` is held in a module-scoped variable for 2.7 to unwrap with, and zeroed if a later login fails. The panel asserts `document.cookie` cannot see the session, so a regression in the cookie flags shows up as a red pill rather than silently

### 2.5 Login — server
- [x] Route `POST /login`: rate limit by account + by source IP (pick a limiter — e.g. `@fastify/rate-limit` or custom Redis counter) — **custom Redis counter** (`src/lib/rate-limit.ts`). `@fastify/rate-limit` budgets *requests*; what is needed here is a failure ladder that only advances on a wrong answer and survives a restart
- [x] Exponential backoff tracking (store attempt count + last attempt time in Redis per account) — counter and lock are separate keys, so serving one wait does not reset the ladder. Account: 5 free, then 2s doubling to a 15 min cap. Address: 30 free, 1s doubling to the same cap, and *not* cleared on success — one account of their own would otherwise let a stuffer reset the sweep limit at will
- [x] Constant-time comparison of `Argon2id(login_key)` against stored hash — Argon2's own `verify`, never `===`
- [x] On match: create session in Redis (256-bit CSPRNG id, store `Argon2id(session_id)` or SHA-256 hash of it, not raw) — SHA-256: the id is already 256 bits of CSPRNG, so a slow hash buys nothing and would be a DoS surface on every authenticated request
- [x] Set cookie `HttpOnly; Secure; SameSite=Strict` with absolute TTL + idle timeout — idle 30 min as the Redis TTL, absolute 12 h stored on the record; `Secure` tracks `TLS_ENABLED` so the unsupported plaintext hatch fails loudly rather than silently dropping the cookie
- [x] On mismatch: generic error, no distinction between "no such user" and "wrong password"
- [x] Added: unknown usernames verify against a decoy hash, so the *timing* does not distinguish them either — measured 22 ms unknown vs 21 ms wrong-password. Without it the two differ by ~20 ms and login becomes the account oracle `GET /salt` was hardened against

> **Deviation worth knowing about.** `@node-rs/argon2` 2.0.2 accepts a `Uint8Array`
> password on `hash` but decodes it as UTF-8 on `verify`, so raw `login_key` bytes hash
> fine and then always fail to verify. Both calls now go through one `argon2Input()`
> helper that base64s the key first — injective over a fixed 32 bytes, so no entropy is
> lost. **Any account created before this change cannot log in**; the stored hash was
> computed over different input. Dev data only, so they were left alone rather than
> migrated.

### 2.6 Session middleware & logout
- [x] Fastify hook: extract session cookie, hash it, look up in Redis, attach `userId` to request — attaches `req.session = { userId, idHash }`; the hook also slides the idle TTL, clamped so it can never push a session past its absolute deadline
- [x] Reject/401 requests with missing or invalid session — one message for absent, forged, idled-out and revoked alike, and a dead cookie is cleared so the browser stops replaying it
- [x] Route `POST /logout`: delete the one Redis session entry
- [x] Route `POST /logout-everywhere`: delete all Redis entries for that user
- [x] Test full loop: signup → login → authenticated request → logout → request now rejected — plus three concurrent sessions killed from one of them, verified down to Redis holding no keys for that user afterwards
- [x] Added `GET /session` → `{ username }`. Not in the plan, but every client needs one call on page load to choose between the dashboard and the login form, and without it 2.6 has nothing to authenticate

> **Deviation: the hook is scoped, not global-with-an-allowlist.** Authenticated routes are
> registered inside a Fastify encapsulation scope that owns the `onRequest` hook, so a route
> is protected by *where it is registered*. An allowlist fails open when someone forgets to
> add a path; this fails closed. Phase 6's `POST /records` is device-authenticated by
> signature rather than by session, so it will need its own scope rather than this one.

### 2.7 vault_key retrieval after login
- [x] Route `GET /vault-key` (authenticated): returns `wrapped_vault_key` — kept separate from the `/login` response on purpose, so a client with a live session but no `kek` (a reload) can tell the two states apart
- [x] Client unwraps it locally with `kek` to get `vault_key`, holds in memory — in the same closure as `kek`, which is why the panel is wired inside the login script rather than its own block
- [x] Test: server response alone is useless without `kek` — the 60-byte blob refuses a stranger's `kek`, the `login_key` the server actually stores, a `kek` with one bit flipped, and the stored salt run against a wrong password guess. Confirmed in the browser too: after a reload `GET /session` still returns 200 while the vault panel has nothing to open the blob with

> Wire-format byte lengths moved to `src/lib/wire-format.ts` — `/signup` and `/vault-key`
> both encode `wrapped_vault_key`, and two copies of "60" drifting apart is how a length
> check ends up validating nothing.

---

## Phase 3 — Vault Storage

### 3.1 Vault write path
- [x] Decide vault_record granularity for v1 (single blob is simplest — pick it, revisit later per Section 15.6) — **single blob**, one row per user in `vault_blobs`, which is what 0.3 already built for
- [x] Client: encrypt vault contents (JSON) under `vault_key` with AES-256-GCM, include `vault_version` in AAD/plaintext — `frontend/lib/crypto/vault.js`; **both**, not either. AAD `"siot/vault/v1" || version(8B BE)` means a blob served under a version it was not written at cannot be opened at all; the plaintext envelope `{ version, contents }` carries the same number independently, so a disagreement is a named error rather than a bare GCM failure
- [x] Route `PUT /vault` (authenticated): store ciphertext + bump `vault_version`
- [x] Server rejects write if client-sent version isn't `current+1` (basic conflict guard) — as a single-statement compare-and-swap (`where vault_version = $2 - 1`), not a read-then-write: two tabs saving at once must not both pass, and a read-then-write lets them. The 409 names the current version in its message

### 3.2 Vault read path
- [x] Route `GET /vault` (authenticated): return ciphertext + version — `cache-control: no-store`, for freshness rather than confidentiality: the blob is opaque to any cache it passes through, but a *stale* one is exactly the rollback the version counter exists to make loud
- [x] Client decrypts with in-memory `vault_key` — exercised in the test console's vault panel, which lives in the same closure as `kek`/`vault_key`, and now also on `Devices` mount in the real React client
- [x] Client caches highest seen `vault_version` in IndexedDB: `frontend/app/src/lib/vault-version-store.js`, one object store keyed **by username**, not one global number. First shipped keyed globally per origin; caught by hand-testing before this was ticked off, because a second account signed into on the same browser reported the first account's higher version as a rollback of its own, unrelated counter. Re-keyed per-account and reverified
- [x] Client refuses/warns if server returns a version lower than cached (rollback detection): lives in `Devices.jsx` rather than a new screen, since that is the one place unlocked and vault-open overlap. It runs before the empty-devices state renders and shows a rust-styled panel (design tokens: rust is reserved for a vault the client will not open) naming both versions and telling the person not to make changes until it is resolved
- [x] Test: manually roll back a vault row in the DB, confirm client surfaces a loud warning instead of silently accepting. Verified by hand end-to-end: signed up, wrote vault v1 then v2 through the test console (cached high-water mark advances to 2 in the real client), `update users set vault_version = 1` directly in Postgres, reloaded, and got the rust "This vault went backwards" panel citing server version 1 against cached version 2 with nothing decrypted. Restoring the true version 2 by hand cleared the warning on the next reload. No automated test; `backend/` still has no test harness (same gap 2.3 already flagged)

> **A vault that has never been written is `{ vault_version: 0, ciphertext: null }`, not a 404.**
> A 404 is a second shape the client has to branch on, and the branch that skips the
> monotonicity check is precisely the one a hostile server would want to steer it into.
> "No vault here" and "here is last week's vault" have to be compared on the same scale.

Phase 3.2 is done. Phase 3 is not: 3.3 (password change) is next.

### 3.3 Password change flow
- [x] Client: derive new `master_key`/`kek` from new password, re-wrap existing `vault_key` (not vault contents), in `ChangePassword.jsx`, reached from a link on `Devices`. `vault_key` comes straight from the keyring, already unlocked to get here; only its wrapping moves. The screen itself is a `Plate` (matching Sign in and Create account), not the `TopBar` shell, since it is a focused single-purpose action, not the main app view; the first pass used `TopBar` and was corrected after hand-testing showed it off-centre and inconsistent. Later change: the link is no longer loose in the top bar. Change password and sign out are both items in an `AccountMenu` under the username, which is the only control in the bar and is olive to say so
- [x] Route `POST /change-password`: update salt (if rotated), login_key_hash, wrapped_vault_key. Salt always rotates; there is no case where keeping the old one is right. Deviation from the item as written: the body also carries `current_login_key`, checked against the stored hash before anything is written. Without it, a stolen session cookie alone (no `kek`, no XSS) could overwrite `wrapped_vault_key` with garbage and permanently orphan the real `vault_key`, since the server has no way to check that a new wrapped blob still decrypts to the same key. Wrong current password is a 403, throttled by its own Redis bucket (`changePasswordThrottle`, keyed by user id) rather than sharing `/login`'s, since getting to this endpoint at all already requires a live session
- [x] Test: old password no longer logs in, new password does, vault contents unchanged/still decryptable. Verified by hand: signed up, changed password, old password rejected at `/sign-in`, new password logs in and unlocks the same vault with no rollback warning. No automated test; same gap as 2.3 and the rest of `backend/`

> Caught during hand-testing, not code review: the client route and the server route were both
> `/change-password`, so a full page reload on that URL got proxied straight to the backend
> (`GET`, 404) instead of falling through to the SPA shell, the exact collision `/sign-in` vs
> `/login` and `/sign-up` vs `/signup` already avoid elsewhere. The client-visible path is
> `/password`; the server route stays `POST /change-password`. Also needed adding to `API_PATHS`
> in `vite.config.js`, the gotcha the frontend README already names.

---

## Phase 4 — Device Identity & Provisioning

### 4.1 Device key derivation (browser side)
- [x] Generate `DEVICE_SECRET` (32B CSPRNG) in browser — `frontend/lib/crypto/device.js`
- [x] Derive `device_data_key` via HKDF info=`"siot/device/data/v1"` — added to `HKDF_INFO` alongside the two account labels, with a note that these two differ from those in kind: firmware computes them too, so they are a wire format shared with every port rather than an internal name
- [x] Derive `ed25519_seed` via HKDF info=`"siot/device/sign/v1"`, derive keypair from it — `frontend/lib/crypto/ed25519.js`. Web Crypto has no seeded `generateKey`, so the seed goes in through the fixed 16-byte PKCS#8 preamble every Ed25519 private key shares, and the public half comes back out through a JWK export (the only route Web Crypto offers from private key to public bytes). No `@noble/ed25519` or `tweetnacl`, same reasoning as `backend/src/lib/ed25519.ts`: the platform already ships an audited implementation
- [x] Generate `DEVICE_ID` (128-bit random)
- [x] Unit test: deterministic derivation from same `DEVICE_SECRET` reproduces same keys — plus RFC 8032 known-answer vectors pinning both the public key and a signature. The 16 preamble bytes are hand-written, and a wrong one would still import cleanly and produce a confident, useless key; the signature vector separately pins that this is pure Ed25519 rather than a prehashed or context variant, which would derive the identical public key and then fail verification at `POST /records` with nothing to point at. One test signs and verifies through Node's `crypto.verify` with a JWK-reconstructed key, which is byte for byte what the server does, so it asserts the real property: what the browser derives is what the server will accept

> **`deriveDeviceKeys` returns the data key and the public key, and zeroes the signing
> seed.** A provisioning screen has no use for signing authority (design 5.1: that is what
> never leaves the device), and the seed is reproducible from `DEVICE_SECRET` by anyone who
> legitimately holds it. `ed25519Sign` is exported anyway, for `node --test` and for a
> stand-in script impersonating firmware that does not exist yet; nothing in `frontend/app/`
> imports it, and an app screen that did would be the bug.

### 4.2 Device registration — server
- [x] Table already has `devices` (from 0.3) — confirm columns match: device_id, sign_pub, owner_user_id
- [x] Route `POST /devices/register` (authenticated): `{ device_id, sign_pub }`, enforce `device_id` uniqueness — `src/routes/devices.ts`. Uniqueness comes from `device_id` being the primary key, not a pre-`SELECT`, same reasoning as the `/signup` username race
- [x] Reject if `device_id` already exists — 409, and it is a *global* uniqueness check (device_id is the PK across all owners), not per-owner; verified by hand that a second account attempting to register the first account's `device_id` also gets 409

> Done out of order and backend-only: 4.1 (browser-side key derivation) and 4.3 (vault device
> record) live in `frontend/lib/crypto/` and were deliberately skipped in this pass — the
> session's instruction was backend work only, no frontend touches. `POST /devices/register`
> was built and hand-verified with a throwaway script generating random `device_id`/`sign_pub`
> bytes directly, standing in for the client derivation 4.1 will eventually produce. No
> automated test; same gap as the rest of `backend/`.
>
> 4.1 has since landed, so the stand-in is retired: `generateDevice()` produces the real
> `device_id`/`sign_pub` this route accepts, and `test/ed25519.test.js` verifies a browser
> signature through the same JWK path `src/lib/ed25519.ts` verifies with.

### 4.3 Device record in the vault
- [x] Client: encrypt `DEVICE_SECRET` under `vault_key`, add entry to vault's device list — `frontend/lib/crypto/vault-document.js`. **Deviation: there is no second encryption.** The whole document is already sealed under `vault_key` by `encryptVault`, so a nested AES-GCM layer under the identical key would add a nonce to manage and no confidentiality at all. `DEVICE_SECRET` is *encrypted in the vault*, which is what design 5.2's table asks for. A separate per-record wrapping starts earning its keep at per-device granularity (design 15.6), where one record could be handed out without the rest of the document; v1 is one blob per user, so there is nothing to hand out
- [x] Include the user's **name** for the device in that entry (design 5.5) — the name lives in the vault and nowhere else; there is no `name` column on `devices` and adding one would be wrong. A test asserts the name does not appear in the sealed blob's bytes
- [x] Ask for the name during setup, before the device exists, so nothing is ever displayed as a bare `DEVICE_ID` — enforced at the data layer: `addDevice` takes the name as a required argument, so there is no way to write an unnamed entry and label it later
- [x] Rename is just a vault write — same `PUT /vault` path, same version bump, no new endpoint. `renameDevice` touches the name and nothing else, so it survives a re-provisioning (design 8.4) unchanged
- [x] Re-save vault via existing `PUT /vault` path (bump version) — `saveVault` in
      `app/src/lib/api.js`, called through `storeVault` in `app/src/lib/vault-store.js`.
      The read and the write are one module rather than two API calls a screen makes,
      because the rollback check from 3.2 has to sit on the read path and a second caller
      is exactly what forgets it: `loadVault` throws `VaultRollbackError` rather than
      returning a flag, so there is no branch to leave unwritten, only a `catch` to leave
      unhandled, which fails loudly on screen instead of quietly in the data. The
      high-water mark is raised only after the blob has actually opened at the version the
      server claimed; a version that arrived with a blob that will not decrypt is not
      evidence of anything and caching it would poison the cache against the real vault

> Superseded: the note that used to sit here said nothing called `PUT /vault` from the
> React client. `AddDevice` does now, which is what closed the item.

> Two design decisions this pass made that the item did not anticipate. **Every function
> returns a new document rather than mutating one**, because `PUT /vault` can lose its
> compare-and-swap and 409, and the caller then has to refetch and re-apply against the
> server's newer document; an in-place edit would have already corrupted the copy it is
> retrying from. And **reading drops entries it cannot parse instead of throwing**: the blob
> is authenticated, so a malformed record means a bug in some version of this client rather
> than tampering, and one bad entry must not make the other devices unreachable. The count
> comes back so a caller can say so rather than swallowing it.
>
> Device names are stripped of C0/C1 controls, the bidi overrides and the zero-width
> characters. Not an XSS defence (React escapes, and the vault is authenticated) but a
> display-integrity one: a right-to-left override can make one device's name render as
> another's, and a device list is exactly where "this is the sensor you think it is" has to
> hold.

### 4.4 Web Serial provisioning tool — UI
> **The supported path, and the only one the app walks a user through.** Chromium + ESP32 is a
> deliberate narrowing (design 5.3, 6.1): it is what keeps the secret out of the clipboard and
> out of source control, and it is the only way the overwrite check in 4.5 can exist at all.
> Other hardware is served by the published protocol plus 4.6, not by a second guided flow.

- [x] Basic page: "Connect device" button using Web Serial API (`navigator.serial.requestPort`) — `app/src/screens/AddDevice.jsx` at `/add-device`. The chooser is deliberately **not** filtered by USB vendor id: the filter would have to enumerate every bridge an ESP32 board might carry (CP2102, CH340, FTDI, the S-series' native USB) and a board missing from that list looks broken rather than unlisted. The `HELLO` handshake is the real check and it tests the thing that matters, which is whether the provisioning sketch is running
- [x] Handle browser support check (Web Serial is Chromium-only — surface a clear message that names the reveal path in 4.6 rather than dead-ending) — names Chromium explicitly rather than saying "unsupported browser". 4.6 does not exist yet, so the copy says the credentials route is coming rather than linking to nothing
- [x] Added: "Add it without one" as a *link* beside the primary button, not a button. It covers **two** cases, and the copy says both: no board to hand right now, and hardware that is not an ESP32 at all. The second is the larger one and is the whole of design 5.3's other half: the guided flow is deliberately one hardware target, and everything else is served by the published protocol (4.7) plus a reveal (4.6). Wording it as only "no board to hand" quietly told every non-ESP32 user this product was not for them. It stays a link rather than a button because it leaves a device half-set-up, so it should not sit where a stray click lands
- [x] UI flow: name the device → connect to board → write — three stages in that order, and **the board is checked before anything is minted**. A board that already belongs to another device therefore costs nothing to discover: no `DEVICE_ID` generated, no vault write, no registration. Doing it the other way round means every refusal burns an identity. One `<form>` dispatching on stage rather than a set of `onClick` buttons, so Enter in the name field does the obvious thing, and a submit fired by Enter still counts as the user gesture `requestPort` requires

> **The write order deviates from design 5.3, and it is about which half-completed state a
> person can be left holding.** 5.3 registers (step 2) before the vault write (step 3).
> Register first and let the vault write fail and the server holds a `DEVICE_ID` and a signing
> key whose `DEVICE_SECRET` only ever existed in that tab's memory: the id is burned and shows
> as an orphan (design 5.4) forever. Vault first and let registration fail and the secret is
> safely stored, the same id can be registered again, and the device list offers exactly that
> button. One order is recoverable and the other is not, so the vault write goes first.
>
> The board write is appended to that same chain, last, for the same reason. The vault is the
> only durable home this secret has: write the board first and lose the tab, and the secret
> exists on a board and nowhere else, happily encrypting records nothing in the world can open.
>
> The screen re-reads the vault immediately before writing rather than trusting what the list
> already had. A write built on a stale version is a 409, and a 409 here costs a freshly minted
> `DEVICE_SECRET` to recover from.
>
> The name is asked for first and is not optional, which is design 5.5 taken literally: there
> is no moment at which a device exists as a bare `DEVICE_ID` waiting to be labelled. `addDevice`
> in the crypto layer already enforces that, so the screen is a friendlier place to say it and
> not the only place it holds. The confirmation echoes the name read back out of the document,
> not the input, since the crypto layer normalises it.

### 4.5 Web Serial provisioning tool — NVS write protocol
- [x] Define simple serial command protocol for the tool ↔ ESP32 bootstrap sketch (e.g. `READ_ID`, `WRITE_CREDS`) — `SIOT HELLO` / `SIOT READ-ID` / `SIOT WRITE`, line-oriented ASCII at 115200, one response line per command. Specified in the sketch header and spoken from the other end by `app/src/lib/provisioning-protocol.js`. Both sides ignore anything not prefixed `SIOT `, because the port also carries ROM bootloader chatter and whatever a serial monitor left behind, and a "first line back" rule would resolve a command with noise
- [x] Write a minimal "provisioning listener" Arduino sketch that just handles NVS read/write over serial (separate from application firmware) — `firmware/esp32-provisioning/`. No WiFi, no network stack, no SIoT wire protocol. base64url hand-rolled rather than taken from the core's libb64, which does padded standard base64; the decoder rejects non-canonical trailing bits, without which several strings decode to the same 16 bytes and `DEVICE_ID` stops being a canonical form of itself
- [x] Implement read-back: tool reads existing `DEVICE_ID` from NVS before writing — and an NVS *error* on that read throws rather than reading as blank, which is the dangerous confusion: a failed read that returned "nothing there" would send the next step straight into overwriting whatever is on the board
- [x] Implement overwrite protection logic: no ID → proceed; matching ID → proceed; different ID → refuse with warning — the decision is in the tool, per design 5.4, because only this side has the vault and can tell whether an id on a board is one of the user's own devices; that difference is the whole content of the warning. **The board enforces it independently as a compare-and-swap**: `WRITE` carries the id the tool believes is there and the board refuses if that is not what it finds. Between the read and the write a user can unplug one board and plug in another, and a check computed for the first would otherwise be applied to the second. **Deviation from this item as written, added after the fact:** there *is* now an override, because "refuse forever" makes a board with a dead device on it permanently unusable, which is a real thing to be stuck with and no vault entry can rescue. It is shaped as an escape hatch and not a path, the same way revealing credentials is (design 5.3.1): the refusal is still the default state and still offers no submit at all; standing it down is a second deliberate click on a link that says what it does; and it does not stay stood down, since reconnecting or disconnecting is a different board and therefore a fresh decision. The compare-and-swap is untouched and still does the work: the override changes which button the *tool* is willing to show, never what the board will accept
- [x] Implement actual write of `DEVICE_ID` + `DEVICE_SECRET` to dedicated NVS partition — `partitions.csv`, a superset of the stock 4MB `default` table with `siot` inserted. A namespace in the stock `nvs` was rejected: the application owns that partition, `nvs_flash_erase()` and a misaimed `Preferences.clear()` wipe all of it, and a factory-reset routine is an ordinary thing for a sketch to have. The write reads both values back and compares in RAM before answering `OK`, so success means the bytes are in flash rather than that an API call returned
- [x] Test round-trip on a real ESP32: provision, power cycle, re-read confirms values persisted — done harder than the item asks. A throwaway PowerShell probe over COM6 covering 18 cases (handshake; blank board reads as `-`; write; read-back; a blank expectation going stale once an id is present; a wrong expectation refused *and storage confirmed unchanged after it*; re-provisioning the same id; rotating to a new one; short, non-alphabet and non-canonical values rejected; missing and extra arguments rejected; unknown command rejected). Then a **full recompile-and-upload followed by a hard reset**, after which `READ-ID` returned the same id: a stronger claim than a power cycle, since it is the one design 5.3 actually rests on

> **The browser transport is verified too.** `provisioning-protocol.js` has 22 `node --test`
> cases and the sketch has the 18-case hardware probe above; `web-serial.js` sits between them
> and can never have either, since `navigator.serial` has no shim worth trusting and the port
> chooser is a native dialog that needs a human. Closed by hand with a throwaway read-only page
> (`serial-check.html`, since deleted): handshake in 26 ms, then `READ-ID` twice returning the
> same id the hardware probe had left on the board. Twice on purpose, because a reader left
> holding a stolen chunk would show up on the second exchange and not the first.
>
> Still unverified: **`AddDevice`'s own write path end to end**, meaning mint, vault, register,
> board, in one run. It needs a signed-in session and an unlocked vault, which neither harness
> could provide, so it is a hand test rather than a gap in the code.
>
> One thing that page existed to catch, because it was a real bug and not a hypothetical: the
> obvious way to write the transport is to race `reader.read()` against a timeout inside each
> exchange, and it is quietly wrong. When the timeout wins the read is still outstanding, and it
> consumes the next chunk off the wire and drops it. That turns the handshake's retry loop, the
> thing that exists to wait out the boot chatter from the DTR/RTS auto-reset, into a way to lose
> the board's answer. It is now a single long-lived pump that owns every read, with callers
> waiting on the buffer it fills.

### 4.6 Reveal credentials — the escape hatch
> Not a second supported path and must not be shaped like one (design 5.3.1). It exists so
> somebody writing their own client for other hardware has something to provision it with;
> without it the published protocol is an invitation with no key attached. Everything below the
> credentials is identical, and the server cannot tell a conforming third-party client from the
> reference library — which is the point.

- [x] "Reveal credentials" control on an existing device, never a step in setup: a section on
      `DeviceDetail` (`app/src/components/RevealCredentials.jsx`), between rename and delete.
      Withheld from an orphan, since there is no vault entry and therefore no secret to show
- [x] Decrypt from the vault in the browser and show `DEVICE_ID` + `DEVICE_SECRET` as base64url, with a copy button: the vault is already open on this screen, so "decrypt" here is reading the entry `use-vault-devices` loaded; there is no second decryption and adding one would be the nested-layer mistake 4.3 already rejected. The values sit in the input field's own ground and rule (`.credential-value`), `user-select: all`, with the copy control in the one link appearance the rest of the app uses
- [x] Reveal on demand, do not stay revealed; never persist the plaintext outside the vault: not localStorage, not a downloaded file. Component state only, so leaving the page hides it, and a `visibilitychange` listener hides it when the tab goes to the background. **Deliberately not a countdown**: a timer that yanks the value away mid-transcription is a UI people work around by screenshotting it, which is a strictly worse resting place than the screen it was on
- [x] State the costs at the moment of revealing, not in docs: it is now in the clipboard and wherever it goes next, there is no overwrite protection (design 5.4), and storage on the target hardware is the porter's problem including surviving a firmware update: an `.alarm` panel above the values, not below them, since a warning under the thing it warns about is a warning read after the decision it was for. Same panel shape as the delete confirmation and the occupied-board override, because all three are one species: a cost stated at the moment of a deliberate act
- [x] Link to the protocol documentation (4.7) from here: a revealed secret with no spec beside it is the wrong half of the answer. It points to `docs/protocol.md` on GitHub, opened only on a click and `rel="noreferrer"`: nothing in this app may reach a third party on load, and a documentation link that did would be telling GitHub who is provisioning a device and when

> Copy elsewhere had to move with it. `AddDevice` told a non-Chromium browser and a
> board-less add that credentials could be read out "once revealing them is built", which
> stopped being true; both now name the device's own page.

### 4.7 Protocol documentation for third-party clients
> The other half of "one hardware target done properly". Section 7 of the design document is
> already the byte-level contract; this is packaging it as something someone can build against
> without reading the whole architecture.

- [x] Write `docs/protocol.md`: HKDF labels, AEAD parameters, nonce construction, AAD layout, CBOR payload shape, signature input, and the three server checks
- [x] Document the `POST /records` API surface: request shape, every rejection and what it means. A table of every status with what to do about it, and the distinction that matters to firmware: 400/401 are "never retry unchanged", 409 is "advance `seq` and rebuild", 404 is "stop, this device has been deleted", and only 5xx is genuinely transient
- [x] State the non-negotiables for a port: persisted `boot_epoch`, exact HKDF labels, no invented equivalents. Plus committing `boot_epoch` to storage *before* the first record of that boot rather than after, and doing the `seq` arithmetic in a real 64-bit integer
- [x] Publish known-answer test vectors, since a port that cannot reproduce them is broken and finding that out from a vector beats finding it out from a server rejection. `docs/vectors/records-v1.json`, plus the same values inline in the document and a step-by-step "check a port against them in this order, the first mismatch is the bug"

> **Three things this item did not anticipate, all of which it needed.**
>
> **The payload shape had to be decided, not just documented.** Design 7.3 says `CBOR {t, r}`
> and stops there. v1 is now: `t` is unsigned seconds since the Unix epoch with `0` meaning
> "this device has no clock" (rendered as that, never as 1970), and `r` is a map of text keys
> to scalars. The CBOR profile is deliberately small: no byte strings, no tags, no
> indefinite lengths, no duplicate or non-text keys: because the decoder runs on a blob a
> device wrote and a device is a program somebody else wrote. That is `lib/crypto/cbor.js`,
> hand-rolled for the same reason `provisioning-protocol.js` is: a general CBOR library
> accepts all of it and hands the result to a dashboard.
>
> **The vectors had to be generated by the shipped code, or they are fiction.** A vector file
> written beside the implementation agrees with the implementation's bugs. So
> `scripts/generate-vectors.js` imports `lib/crypto/` through the same path the browser uses,
> and `test/protocol-vectors.test.js` re-derives every field on every `npm test`. The
> document cannot drift from the file, and the file cannot drift from the code.
>
> **Writing the record format down meant building the client half of it.** `lib/crypto/record.js`
> (nonce, AAD, signing input, encrypt, decrypt) is what 6.3 needs anyway, and there was no
> way to publish vectors for a format nothing on this side could produce. `decryptRecord`
> re-checks the nonce against the `seq` before decrypting: the server runs that check too,
> and the server is the party this is defending against.
>
> Verified against a running server with a throwaway probe (since deleted), 17 checks: both
> published bodies posted verbatim and accepted (201), the first replayed and refused (409),
> a signature with one bit flipped refused (401), a `seq`/nonce mismatch refused, both blobs
> read back byte-identical and decrypted to the published payloads, `last_seq` returned as
> the full uint64 string, and the device deleted afterwards so the probe re-runs clean. The
> suite is 127 `node --test` cases, up from 109.
>
> One correction the writing turned up: `GET /devices/:id/records` does not return `sig`, and
> the document now says so and why. The signature authenticates a record to the *server*,
> which cannot decrypt it; a reader holding `device_data_key` already has the record's own
> GCM tag over an AAD binding the `DEVICE_ID` and the `seq`, which is strictly stronger.

### 4.8 Device list — names and liveness
- [x] Route `GET /devices` (authenticated): the metadata the server legitimately holds per device — `device_id`, `last_seq`, and when its newest record arrived. No names, because it has none — `src/routes/devices.ts`, scoped to `owner_user_id = req.session.userId`
- [x] Decide how last-seen is stored: `max(created_at)` over `records`, or a `last_seen_at` column on `devices` updated alongside `last_seq` in the Phase 6 insert. **Chosen: the column** (migration `1785626993678_devices-last-seen.js`) — `records` has no per-device covering index that makes `max()` cheap once a device has years of history, and `last_seq` already lives on `devices` for the identical reason. Nothing writes it yet; that lands with the Phase 6 insert, so every device currently reads back `last_seen_at: null`, which is correct until then
- [x] Client: join the server's list against the vault's device records by `DEVICE_ID`, so names come from the vault and liveness from the server — `app/src/lib/device-list.js`, called from `Devices.jsx` after one `Promise.all` over `loadVault` and `GET /devices`. The join key is `DEVICE_ID` and nothing else: names are not identifiers, are not unique, and two devices called "sensor" are the user's business rather than a constraint violation. Vault order is kept rather than the server's, since that is the order the person added them in and the server's (creation time) would silently disagree
- [x] Show **when it was last heard from**, not just a dot (design 5.6) — `app/src/lib/last-seen.js`. No threshold anywhere: a sensor that wakes hourly is healthy at 59 minutes and a doorbell is not, so a timestamp lets the person who chose the reporting interval be the one who judges it. Relative phrasing on the row, the exact timestamp in its `title`. A record dated in the future (a server clock running ahead) is named as that rather than rendered as "in 3 minutes", which would read like a schedule
- [x] Never phrase "offline" as a fact about the device: the client knows it has not received a record, not why. A withholding server is indistinguishable from a flat battery — held by a test that asserts the absence rather than by review: every gap from a minute to two and a half years produces a "Last record ..." sentence and none of them matches `offline|dead|down|unreachable|inactive`
- [x] Handle the two mismatch cases visibly: a device in the vault the server does not know, and a device the server reports that the vault has no record for (an orphan — see design 5.4) — three states, `PAIRED`/`UNREGISTERED`/`ORPHAN`, and the two mismatches are worded by what can be done about them rather than by severity. An unregistered device is recoverable (the secret is in the vault, the same id can be registered again) and gets a "Finish registering" button that re-derives `sign_pub` from the stored secret, since the public key always was derived rather than stored. An orphan is not recoverable at all: the `DEVICE_SECRET` is gone, so everything that device has uploaded or will upload is permanently unreadable, and it is styled rust, the token reserved for a vault that will not open, rather than `--alarm`, which is for something the person did or can retry

> `device-list.js` and `last-seen.js` deliberately contain no crypto and no React, so
> `node --test` covers them directly: the three join outcomes are tedious to reproduce by hand
> (an orphan needs a vault entry deleted out from under a registered device) and easy to get
> subtly wrong. 17 new cases, and the suite is 81, up from 65. That is still not a test of the
> screens; `Devices.jsx` itself is uncovered, same gap as the rest of the client.

### 4.9 Device management: rename, delete, and reclaiming the board

> **This is the exit 4.8 shipped without.** That item deliberately renders an orphan as
> permanently unreadable, which is true and honest, and then leaves it sitting in the list
> forever with records nothing can open consuming storage nothing can reclaim. An unregistered
> device has a "Finish registering" button; an orphan has no button at all. Delete is the one
> that belongs there.

> **A delete is two deletes and they cannot be one transaction.** The vault entry goes by
> `PUT /vault` and the server row by `DELETE /devices/:id`, and nothing can make those atomic.
> So the order is chosen the way 4.4 chose the write order: by which half-finished state a
> person can be left holding. **Server row first.** If the vault write then fails, the device
> reads as `UNREGISTERED` (in the vault, unknown to the server), a state 4.8 already renders
> and which costs nothing to retry. Vault entry first, and a failed server delete leaves an
> `ORPHAN`: records that can never be decrypted, storage that can never be reclaimed, and a
> `DEVICE_ID` that can never be registered again because the row still holds the primary key.
> One order is recoverable and the other manufactures exactly the state this item exists to
> provide an exit from.

- [x] Route `DELETE /devices/:device_id` (authenticated, owner-scoped): a hard delete of the
      `devices` row. `records` and `grants` need no second statement, since all three foreign
      keys are already `ON DELETE CASCADE` (`1785456000000_initial-schema.js`,
      `1785650000000_grants.js`), so the blobs go with the device by construction rather than
      by a cleanup path someone has to remember to write — `src/routes/devices.ts`, registered
      inside `requireSession`'s scope like the rest of that file. One statement, with the
      ownership check in the `where` clause rather than a preceding `select`: same shape as the
      `last_seq` and `vault_version` compare-and-swaps, so a device that changes hands between
      a check and a write cannot be deleted on the strength of the check. 204, no body
- [x] 404 for "not yours" and "does not exist" alike, matching every other cross-owner lookup
      in `devices.ts`. The client treats that 404 as success when retrying a delete that
      failed partway: the goal state is "not there", and a delete that already landed is in it
- [x] No soft delete, no tombstone. A tombstone is a retained record of a device someone asked
      to erase, and it would hold the `DEVICE_ID` primary key occupied forever, so the id
      could never be re-registered and the board never cleanly reused
- [x] Grants cascade in both directions and that is correct, not collateral damage: a grant
      naming the deleted device as the source wraps a key whose records no longer exist, and
      one naming it as the recipient is addressed to a device whose `device_data_key` died
      with its vault entry. Neither is openable by anyone afterwards, so keeping the row would
      preserve only its metadata (design 13.1 already counts grant edges as server-visible)
- [ ] Consider batching the record delete ahead of the device row if a long history makes the
      cascade slow enough to hold locks. Batching is safe *here* specifically because the
      target state is total removal, so a pass that dies halfway is resumable rather than
      corrupting. Measure before building it; at v1 record volumes this is very likely a
      non-issue

> **Batching was considered and deliberately not built**, per the item's own "measure first".
> Nothing here has a record volume where it could matter yet. What the consideration *did*
> turn up is a real gap, now closed: Postgres does not index the referencing side of a foreign
> key automatically, and `grants.device_b_id` had no index. `1785650000000_grants.js` indexed
> `device_a_id` only, because until this route existed `grants` was only ever read by "grants
> targeting this device". Both grant columns cascade, so every device delete had to find rows
> naming it on either side, and the `device_b_id` half was a sequential scan of the whole table
> while holding the delete's locks. Migration `1785660000000_grants-device-b-index.js` adds it.
> That is not the batching this item raises; it is the ordinary index a cascading foreign key
> wants, cheap now and expensive to discover once the table is big enough to feel the scan.

- [x] A per-device surface for the actions, rather than more buttons on the list row. 4.6's
      reveal control needs the same home ("on an existing device, never a step in setup"), and
      three destructive-or-sensitive controls crowded into a row is how a stray click lands on
      the wrong one. Same reasoning that moved sign-out into `AccountMenu` —
      `app/src/screens/DeviceDetail.jsx` at `/device/<DEVICE_ID>`. **Singular, and that is not a
      typo**: `/devices` is a server path and `API_PATHS` matches by prefix, so `/devices/<id>`
      would be proxied to the backend on a reload, the same collision `/add-device` and
      `/password` already exist to avoid. The `TopBar` shell rather than a `Plate`, unlike
      `ChangePassword` and `AddDevice`: those are one focused action each, reached and left,
      and this is the app's view of a thing that exists with several actions on it. It reads
      its own vault and device list rather than being handed them, so the URL survives a reload
- [x] Rename in the UI. `renameDevice` has existed in `vault-document.js` since 4.3 and
      nothing calls it, so the vault holds a name the person can set exactly once, during
      setup, and never correct — a section on the device page, and an ordinary vault write:
      same `PUT /vault`, same version bump, no endpoint. It re-reads the vault immediately
      before writing rather than trusting the copy the screen loaded, the same discipline
      `AddDevice` uses and for the same reason (a write on a stale version is a 409). The field
      shows the stored name back after saving, not what was typed, because the crypto layer
      normalises it
- [x] The delete confirmation names what it destroys, in the moment: the device's name, that
      every record it uploaded is being erased from the only place it exists, and that this
      cannot be undone by anything the person still holds. Shaped like the occupied-board
      override (a second deliberate action, not armed by default, not staying armed), because
      it is the same species of thing. `DeleteSection` in `app/src/screens/DeviceDetail.jsx`:
      The unarmed state offers no destructive control at all, only a link that says what it
      arms; the armed state is an `.alarm` panel naming the device and stating that the
      ciphertext on the server and the key that opens it are being erased together, with the
      ordinary way out (&ldquo;Keep it&rdquo;) below the button. **What &ldquo;does not stay
      armed&rdquo; means here**, since there is no cable to unplug: it disarms whenever the
      device's own state changes underneath it. A reload that discovers the server row is
      already gone turns a paired delete into an unregistered one, and the act that was
      confirmed is no longer the act that would happen
- [x] Say that the board keeps running. A dashboard delete does not touch NVS: the firmware
      still holds `DEVICE_SECRET` and will keep uploading into 404s until someone reprovisions
      or erases it. A confirmation that implies the hardware was dealt with is lying about
      where the boundary is. Said in the confirmation *and* again in the completed state,
      because that is the screen someone is looking at when they decide they are finished
- [x] Offer the export (6.4) from the confirmation. It is the only way the readings survive
      the delete, and the moment someone is about to destroy them is the only moment offering
      it is useful. Ordering note: if 4.9 lands before 6.4, the confirmation ships without the
      offer rather than with a dead link

> Taken literally: 4.9 landed before 6.4, so the confirmation ships without the offer. It says
> the readings exist nowhere else, which is the true half; the item stays open because the
> sentence that would let someone act on that is the one that is missing, and adding it is a
> line of copy plus a call once 6.4 exists.
>
> **Closed once 6.4 landed.** The armed confirmation for a paired device now ends "The readings
> exist nowhere else. Want a copy first? Download them", a link to the Download section on the
> same page rather than a second pair of export buttons beside the destructive one. Only for a
> paired device, which is exactly when that section is rendered: an orphan's records cannot be
> opened and an unregistered device has none on the server, so the link is never dead.

- [x] Delete is the only action available on an **orphan**, and it is server-only: there is no
      vault entry to remove, so the two-step order above collapses to one step. `Found`
      already withheld rename from an orphan, and `DeleteSection` reads the state rather than
      taking a flag, so the two collapsed cases cannot drift from the join that produced them
- [x] Delete on an **unregistered** device is the mirror image, a pure vault write with no
      server call, since the server has no row to delete. This is also the retry path for a
      paired delete that got halfway: the server step already succeeded, so what is left *is*
      the unregistered case, and the error message says exactly that rather than "it failed"
- [x] Optional `SIOT ERASE <expected-id>` in the provisioning sketch, carrying the expected id
      as the same compare-and-swap `WRITE` does (4.5), so a board swapped between the read and
      the erase is refused. It adds no exposure `WRITE` does not already have, and it means a
      retired board stops being a live `DEVICE_SECRET` sitting in flash for a device that no
      longer exists. Optional because `WRITE` already reclaims a board for a new device; this
      is for the board going in a drawer: **and `-` is not accepted as the expectation.** A
      wildcard erase is a command that wipes whichever board happens to be plugged in, which
      is the exact shape the swap exists to refuse, and there is nothing to erase on a blank
      board anyway. Inside the sketch the secret is removed before the id: interrupted between
      the two, a board with an id and no secret reads as occupied and so is not silently
      written over, while the other order leaves a board that reads blank while still holding
      the old secret in flash. Verified by reading both keys back before answering `OK`, the
      same way `WRITE` verifies itself

> **It has a caller, because a command with none is dead code.** `eraseCommand` in
> `provisioning-protocol.js`, `ProvisioningSession.erase` in `web-serial.js`, and
> `components/EraseBoard.jsx` on the completed-delete state of `DeviceDetail`, which is the
> screen that already says "provision it for another device, or erase it, to stop it
> reporting" and until now gave nobody a way to act on the sentence. Offered there and
> nowhere else: a board carrying a device that still exists is reclaimed by provisioning over
> it, which `AddDevice` already does with the vault available to name what is being replaced.
> The three cases are `classifyBoard`'s, reused rather than rewritten: the board that was that
> device's is erased, a blank one says there is nothing to do, and a board belonging to a
> different device is refused with no override, since the way to erase that one is from its
> own page after deleting it there.
>
> Verified on real hardware over COM6 after a recompile and upload, 19 checks: the handshake;
> an erase against a blank board refused as `STALE` rather than quietly succeeding; write and
> read back; an erase carrying the wrong expectation refused *and storage confirmed unchanged
> afterwards*; missing, wildcard, short, non-canonical and extra arguments all refused, with
> the board still holding its id after every one of them; the matching erase accepted; the
> board reading blank; a second erase of the same id refused as `STALE`; and an erased board
> taking a blank-expectation write again, which is what makes it genuinely reusable rather
> than merely empty. Then separately: write, erase, close the port, reopen it (which
> hard-resets the board over DTR/RTS), and `READ-ID` still returns `-`, so the erase is in
> flash rather than in RAM. Two more `node --test` cases for the codec; the suite is 129.
- [x] Forward note for 5.6: a 404 from `POST /records` means this device has been deleted and
      no amount of retrying will change that, so it must not be handled as the same class of
      failure as a network drop. A deleted device that retries forever is a board flattening
      its battery against a server that will never accept it. **Closed by 5.6 itself**: the
      firmware's `isDeleted()` latch stops further sends on a 404 without touching the radio
      again, which is this note acted on rather than just written down. Left unticked until
      now purely because 5.6 landed in a later pass and nothing came back to check this box
- [x] Test: delete a paired device and confirm the records are gone from Postgres, the vault
      entry is gone, and the `DEVICE_ID` can be registered again; delete an orphan and an
      unregistered device and confirm each takes its one step and no more; kill the vault
      write after the server delete and confirm the device lands in `UNREGISTERED` rather than
      anywhere new; confirm a second account gets 404 deleting the first account's device
> Both halves are automated. `backend/test/devices.test.ts` covers the server: records, both
> grant directions and queued commands are gone from Postgres after a delete, the `DEVICE_ID`
> registers again, a second account's 404 is byte-identical to a nonexistent device's, and a
> deleted device uploading gets the 404 firmware latches on. For the client, the two-step order
> moved out of the screen into `app/src/lib/delete-device.js`, with the server call and the vault
> passed in, and `frontend/test/delete-device.test.js` covers the orphan and unregistered single
> steps, a failed vault read or write after the server delete (lands in `UNREGISTERED`, retry
> finishes) and the 404 fold. The screen itself is still not walked in a browser.

> **The client half is built and not yet walked.** `deleteDevice` in `app/src/lib/api.js` folds
> a 404 into success, for the reason the item two above gives: the endpoint answers 404 for
> "not yours" and "does not exist" alike, and the goal state is *absence*, which a delete that
> already landed is in. The vault step is idempotent the same way, skipping the write when the
> entry is already gone rather than throwing `no such device in the vault` at a retry that has
> nothing left to do. Deleting is a terminal state on the device page rather than a redirect to
> the list: the device really is gone, so re-reading would render "No such device", which is
> true and says nothing about what just happened, and a row quietly vanishing from a list is
> not a confirmation.
>
> **The server half of that test is done; the halves that need a client are not.** A throwaway
> Node probe (since deleted, same as 4.5's PowerShell one) drove two accounts, two devices,
> five records and two grants — one naming the device as source and one as recipient, so both
> cascade directions were exercised rather than assumed. 20 checks, all passing: records and
> grants both gone from Postgres and the *other* device's untouched; the device dropped out of
> `GET /devices` and its records route 404s; an unauthenticated delete 401s, a second account
> gets 404, a made-up id gets 404, and none of those three deleted anything; a second delete of
> the same id gets 404 (the idempotency the client leans on); and the `DEVICE_ID` re-registers,
> comes back at `last_seq` 0, and accepts a record at the `seq` the deleted rows had used, which
> is the property that makes the id genuinely reusable rather than merely re-insertable.
>
> Still untested: the vault entry going, the orphan and unregistered single-step paths, and
> killing the vault write after the server delete to confirm the device lands in
> `UNREGISTERED`. Those need the client half, which now exists, so they are a hand test rather
> than a gap in the code. No automated test either way; `backend/` still has no harness, same
> gap as everything since 2.3.

> **What the per-device surface pulled out of `Devices.jsx` on the way.** Three things that
> were written for one screen and are now needed by two, and in each case the second copy is
> the one that would have been written wrong:
>
> - `app/src/lib/use-vault-devices.js`, the load: `loadVault` and `GET /devices` in one
>   `Promise.all`, the join, and the **rollback branch**. `loadVault` already makes a rollback
>   impossible to ignore by throwing (3.2); this makes the handling of it impossible to write
>   twice. It also carries the vault `version` out with the document rather than discarding it,
>   since every vault edit is a compare-and-swap against the version it was read at.
> - `components/RollbackWarning.jsx` and `components/DeviceStateNote.jsx`. The state notes take
>   their wrapper class as a prop, because the same words sit in two grounds: inside the device
>   list a note is `.device-note`, set into the ruled block it hangs from, and on a screen of
>   its own it is a member of the `.alarm` / `.success` / `.board-note` status family. What
>   must not differ between the two is the copy.
> - `.unreadable`, the fourth member of that family, in rust. The orphan note needed one: on
>   the device page there is no `.device-orphan` row to inherit the rust rule from, and
>   `--paper` on the paper ground is invisible. New token `--rust-ground`, matching what
>   `--alarm-ground` is to `--alarm`, so the panel reads the same on a plate and on the page.
>
> `app/src/lib/sequence.js` is new rather than moved: `last_seq` is a bare uint64 and says
> nothing to a reader until it is split back into `boot_epoch` and `msg_counter`. Always
> `BigInt`, never `Number` (the value leaves the safe integer range once `boot_epoch` passes
> 2^21, and the failure is silent rounding), and it is deliberately worded "boot 3, message
> 412" rather than "412 records": whether a boot's first record carries counter 0 or 1 is the
> firmware's business, so the phrasing claims only what the number actually says. Six tests,
> and the suite is 109, up from 103.
>
> The device name in the list is now the link to its page, in the ordinary link appearance
> CLAUDE.md pins down: olive, 600, underlined on hover. A device name is the one thing on the
> row a person came looking for, so it is the thing to press, and a separate "Open" control
> beside it would be a second appearance for the same navigation.
>
> **Not verified in a browser.** The suite passes and the client builds, but the screens
> themselves are uncovered as always, and the Chrome session available to this pass dropped
> before the flow could be walked. Hand test: sign in, unlock, open a device, rename it,
> reload. Then delete: a paired device (both steps, and confirm the row is gone from Postgres
> and the vault entry with it), an unregistered one (vault only), and an orphan (server only,
> made by deleting the vault entry out from under a registered device).

---

## Phase 5 — ESP32 Library & Wire Protocol

> **Nothing outside the ESP32 Arduino core is compiled in.** mbedTLS (HKDF, AES-256-GCM on
> the hardware accelerator), libsodium (Ed25519) and TinyCBOR are all already on the core's
> default include and link lines, so 5.1's "need a small C++ implementation or existing lib"
> and 5.4's "or a small Ed25519 lib" resolved to neither: no vendored crypto, no dependency to
> pin, no second implementation to get wrong. Same reasoning as `backend/src/lib/ed25519.ts`
> using Node's own. (mbedTLS has no Ed25519 in any version, which is what libsodium is for.)

### 5.1 Library skeleton
- [x] New Arduino/PlatformIO library project (`SIoT` lib) separate from example sketches: `firmware/SIoT/`, an Arduino library with `library.properties`, compiled with `arduino-cli --libraries firmware`
- [x] NVS read helpers for `DEVICE_ID` / `DEVICE_SECRET` from the dedicated partition: the same partition, namespace and keys the provisioning sketch writes, opened read-write even to read (a read-only open of a never-written namespace fails, and an unprovisioned board is a state to report rather than crash on)
- [x] `SIoT.begin()` takes no credentials: on the supported path the device already has them (design 6): and there is no overload that accepts any, deliberately
- [x] Key derivation on-device: HKDF-SHA256 (need a small C++ implementation or existing lib: mbedTLS has primitives): `mbedtls_hkdf` with an empty salt; `CONFIG_MBEDTLS_HKDF_C` is on in the core's build
- [x] Derive `device_data_key` and `ed25519_seed` on boot: and zero `DEVICE_SECRET` immediately afterwards. Both keys are reproducible from it and it is never needed again, so it does not sit in RAM for the life of the sketch waiting to turn up in a core dump

### 5.2 Sequence counters
- [x] Persist `boot_epoch` to non-volatile storage (NVS on ESP32), increment once on boot before any record. This one is not optional on any port, unlike credential storage: a device that forgets it repeats a `seq`, and that is nonce reuse: **in the `siot` partition, not the application's own `nvs`**, which is the decision the item does not make and the one that matters most here: a `Preferences.clear()` or an `nvs_flash_erase()` in an ordinary factory-reset routine reaches the app partition, and losing this counter there would make nonce reuse routine rather than unlikely. Written and then *read back* before `begin()` returns, and if it cannot be committed the library refuses to produce records at all: no telemetry is a great deal better than nonce reuse. `SIOT ERASE` deliberately leaves it behind, since a counter is not a secret and a re-provisioned board should keep a sequence that only moves forward
- [x] Track `msg_counter` in RAM, reset to 0 each boot, increment per record: per *record*, not per upload attempt, which is what makes a retry safe: the same bytes at the same `seq` are the same record, while a rebuilt record at that `seq` would reuse the nonce
- [x] Compose `seq = (boot_epoch << 32) | msg_counter`
- [x] Test: power-cycle device repeatedly, confirm `boot_epoch` strictly increases and never repeats: observed across four resets on real hardware, including the one the upload performs and the ones a port open triggers over DTR/RTS: `boot_epoch` read 1, 2, 3, 4 with `msg_counter` back at 0 each time. `UINT32_MAX` is a hard stop rather than a wrap

### 5.3 Nonce & AEAD
- [x] Build nonce as `0x00000000 || seq` (12 bytes)
- [x] Implement AES-256-GCM encrypt using ESP32 hardware acceleration (mbedTLS): `mbedtls_gcm_crypt_and_tag`, with the tag appended to the ciphertext, which is what the wire format means by `ciphertext`
- [x] Build AAD: `version(1B) || DEVICE_ID(16B) || record_type(1B) || seq(8B)`: both constants fixed, per the 6.1 note and `docs/protocol.md` section 5
- [x] Unit test (on-device or host-side mock): encrypt/decrypt round-trip with known test vectors. Done against the real thing rather than a mock: records built on the board were decrypted by `frontend/lib/crypto/record.js` under a key derived from the same `DEVICE_SECRET`. TinyCBOR encoded them and the hand-rolled JS decoder read them, so it is a cross-implementation check rather than a round trip through one codec

### 5.4 Signing
- [x] Implement Ed25519 signing (mbedTLS or a small Ed25519 lib) over `AAD || nonce || ciphertext`: libsodium's `crypto_sign_ed25519_seed_keypair` and `crypto_sign_ed25519_detached`
- [x] Unit test: signature verifies with the derived public key. Verified by the server, against a `sign_pub` **the browser derived and registered**, which is the property that actually matters: the two implementations agree about the HKDF label, the seed expansion and the signing input, or the upload is a 401

### 5.5 CBOR payload
- [x] Pick a CBOR library for the readings payload (`t`, `r` fields): TinyCBOR, already in the core
- [x] Define how the device owner's sketch supplies readings (simple API: `siot.addReading(name, value)`): overloaded for double, int, long long, bool and text, into a fixed-size buffer with no heap. `t` comes from `time()` and is sent as 0 when the clock has never been set, which a client renders as "this device has no clock" rather than as 1970: `seq` is the authoritative order, so a device with no route to NTP is fully functional

### 5.6 Upload
- [x] HTTPS POST client on ESP32 (WiFiClientSecure) with SPKI pin configured: **deviation: the certificate is pinned, not its SPKI.** `WiFiClientSecure` exposes no hook for a public-key hash and there is no supported way to reach into the handshake for one from Arduino. Pinning the certificate is strictly narrower, so it errs towards refusing rather than accepting; rotation for pinned devices is design 15.1's open problem either way. The pin is required, not optional: a sensor has no user to notice a warning page, so an unpinned device hands its records to whatever answers on that address
- [x] Implement `POST /records` body: `{ device_id, seq, nonce, ciphertext, sig }`: `seq` as a decimal string, never a JSON number
- [x] Handle upload failure/retry (network drop, don't lose readings silently: decide buffering strategy, keep it simple for v1): **decided: no buffer.** Retries re-send the same bytes with backoff, and only `NetworkFailure` and `ServerFailure` are retried, since a 400 or a 401 is a record that will be refused identically forever. A record that cannot be delivered is dropped and leaves a gap in `seq`, which 6.3 surfaces as possible missing data rather than smoothing over. The 404 is latched (`isDeleted()`), which closes 4.9's forward note: further sends fail immediately without touching the radio, rather than flattening a battery against a server that will never accept them
- [x] End-to-end test against local dev server: one real reading, uploaded, verified
  > Done on 2026-10-03 over WiFi and the pinned certificate: records from the board were accepted and decrypted in the browser's Readings section (boots 6 and 7, message counters advancing, the restart between them reported as a restart). Two things went wrong on the way, both outside the library: the dev server kept serving the old certificate until it was restarted (it reads the cert once at startup), and `arduino-cli upload` flashes the last build rather than recompiling after `secrets.h` changes. The sketch now reads WiFi and server details from a gitignored `secrets.h`, bounds the WiFi and NTP waits, and `lastError()` carries the HTTPClient and mbedTLS reason so a firewall, a pin mismatch and a bad clock read differently. The dev cert had to be regenerated (its SANs predated this network's address).

> **Everything but the last hop is verified on hardware; the last hop needs a WiFi network
> this session did not have.** A throwaway sketch drove the real library on the real board
> with no radio: read the credentials out of the `siot` partition, derived both keys, advanced
> and persisted `boot_epoch`, and built two records through `buildRecord`, which were then
> posted to the running server from the PC. 21 checks, all passing: both accepted (201), which
> is the server running design 7.4's three checks against bytes this machine did not build;
> the first replayed and refused (409); a signature with one character changed refused; `seq`
> advancing by exactly one with `msg_counter` starting at 0; the nonce equal to
> `0x00000000 || seq` for both; both blobs read back and **decrypted with the browser's own
> `device_data_key`** into the readings the sketch added; and `last_seq`/`last_seen_at`
> updated. What that leaves untested is `WiFiClientSecure` and the pinned certificate, which
> is one function (`post`) and needs a network to point at.

### 5.7 Example sketch
- [x] Minimal example: `SIoT.begin()` reading NVS creds, define one reading (e.g. temperature), loop + upload every N seconds: `examples/Temperature`: the internal temperature plus RSSI and free heap, every thirty seconds. It stops for good on `isDeleted()` rather than looping into refusals
- [x] Document in README how a user writes their own sketch against the library: `firmware/SIoT/README.md`, including the two things that would otherwise waste an afternoon: the sketch needs `partitions.csv` beside it (without it the credentials sit at an address the image's table does not describe, and a perfectly provisioned board reports `NotProvisioned`), and provisioning comes before flashing the application, not after

> **`buildRecord()` is not in the roadmap and earns its place.** It hands back the
> `POST /records` body without sending it, which is the seam design 6.1 asks for: WiFi is one
> transport, and a device on LoRa or a cellular modem still wants the record built by code
> that has been checked. It is also what made the hardware test above possible without a
> network, and what it returns holds only ciphertext, a signature and public identifiers, so
> it is safe to log or forward.

---

## Phase 6 — Server-Side Record Validation

### 6.1 Records endpoint
- [x] Route `POST /records` (device-authenticated via signature, not session) — `src/routes/records.ts`, registered in its own public scope in `app.ts`, alongside (not inside) the `requireSession` scope: a device never holds a session, so that hook would reject every upload with a 401 before the real, signature-based authentication ever ran
- [x] Look up `device_id` → fetch `sign_pub` — 404 on an unknown `device_id`; not an anti-enumeration concern the way `/salt` is, since design 5.2 already lists `device_id` as something the server legitimately knows
- [x] Check 1: `Ed25519_verify(sign_pub, AAD||nonce||ciphertext, sig)` — `src/lib/ed25519.ts`, Node's native `crypto.verify` via a JWK-reconstructed public key (no dependency needed for something the platform already implements: an Ed25519 JWK is just `{kty:'OKP', crv:'Ed25519', x: <the same 32 raw bytes>}`)
- [x] Check 2: `seq > last_seq[device_id]` — a single-statement compare-and-swap (`update devices set last_seq = $2 ... where last_seq < $2`), same reasoning as the `vault_version` CAS in `vault.ts`: two uploads racing for one device must not both pass a separate read
- [x] Check 3: nonce matches `0x00000000 || seq` — `src/lib/seq.ts`
- [x] On pass: store blob in `records` table, update `last_seq` (and `last_seen_at`, closing the gap Phase 4.8 left open) — same transaction as the check 2 CAS
- [x] On fail: reject with 4xx, no partial writes — the CAS and the insert share one transaction, so a failed insert (e.g. the belt-and-braces unique-constraint catch) rolls back the `last_seq` bump too

> **Deviation worth knowing about.** Design 7.3's AAD is `version(1B) || DEVICE_ID(16B) ||
> record_type(1B) || seq(8B)`, but the same section's own `POST /records` example body is
> `{ device_id, seq, nonce, ciphertext, sig }` — no `version` or `record_type` field. Read
> literally, the server cannot reconstruct the AAD it needs to verify without them. Resolved
> by treating `version` and `record_type` as fixed v1 protocol constants (`PROTOCOL_VERSION =
> 1`, `RECORD_TYPE_V1 = 0` in `src/lib/wire-format.ts`), not wire fields — both sides derive
> the same AAD bytes from a constant plus the `device_id`/`seq` already on the wire.
> `record_type` is reserved for Phase 7's per-schema record types; every record is type 0
> until then. Firmware built against `docs/protocol.md` (roadmap 4.7, not yet written) needs
> this stated as a non-negotiable, the same way `boot_epoch` persistence already is.
>
> Verified by hand with a throwaway script standing in for the Phase 5 firmware / Phase 4.1
> browser derivation (neither exists yet): generated an Ed25519 keypair and `device_id`
> directly, registered it, then walked every path — a correctly signed upload (201), a replay
> of the same `seq` (409), a tampered signature (401), a `seq`/nonce pairing that doesn't match
> (400), an unknown `device_id` (404), and a `boot_epoch` jump to confirm the monotonicity
> check holds across the full uint64 range rather than just JS-safe integers. No automated
> test; same gap as the rest of `backend/`.

### 6.2 Records read endpoint
- [x] Route `GET /devices/:id/records` (authenticated, owner or grant-holder only — grants come in Phase 8, stub owner-only check for now) — `src/routes/devices.ts`; 404 for both "not yours" and "does not exist", same anti-enumeration reasoning as the rest of this file
- [x] Return raw ciphertext blobs + metadata (seq, nonce, timestamp) for client-side decryption
- [x] Pagination / range query by seq or time — cursor is `seq` (`after_seq`, exclusive), not time: `seq` is the authoritative order (design 7.1) and the device's own clock is never trusted for anything else either. Ascending order, page size 1-500 (default 100)

> Verified by hand in the same session as 6.1: uploaded five records, paged through them two
> at a time and confirmed the cursor lines up with a single unpaged fetch, confirmed a second
> account gets 404 on the first account's device, confirmed an unauthenticated request gets
> 401, and confirmed a made-up `device_id` gets the same 404 a real-but-foreign one does. No
> automated test.

> **Reopened by 6.3 and closed again: the route now pages in both directions.** As shipped it
> was ascending-only, which is right for an export (6.4 walks the whole history forwards) and
> useless for a device page, where the only way to reach the *newest* record was to page
> through every record before it. Added: `order` (`asc`, the default, or `desc`) and
> `before_seq`, the exclusive upper bound that `after_seq` already was on the lower side. The
> index is `(device_id, seq desc)` from the initial schema, so the direction that was missing
> is the one the index was built for. `order` is an enum of two literals mapped through a
> lookup rather than interpolated, so the SQL string stays a constant; the bounds are built
> into the `where` clause rather than defaulting to a sentinel above the uint64 range, which
> would have been a magic number to get wrong once. A page stays contiguous in `seq` between
> its bounds in either direction, which is the property 6.3's gap detection rests on: adjacency
> in a response is adjacency in what the server holds, so a gap between two rows is real and a
> gap at the edge of a page is not claimable.

### 6.3 Client-side decrypt & display
- [x] Fetch device's `device_data_key` from decrypted vault — `app/src/lib/use-device-records.js`,
      HKDF over the `DEVICE_SECRET` the vault already holds open on this screen. Derived once
      per page and zeroed when the page is done, rather than once per screen: a key that lives
      as long as the tab is a key sitting in memory through every idle minute someone leaves it
      open. Best effort in a garbage-collected runtime, the same caveat `deriveAccountKeys`
      states, and it costs a line
- [x] Decrypt records client-side, verify AAD matches expected device/type — `decryptRecord`
      (`lib/crypto/record.js`, already shipped with 4.7) does both: the AAD binds
      `version || DEVICE_ID || record_type || seq`, so a record moved to another device or to a
      different sequence position will not open, and the nonce is re-checked against the `seq`
      *before* decrypting, which is the client's own copy of the server's check 3. The server
      having run it is not a reason to skip it, since the server is the party this defends
      against. **A record that will not open stays in the list**, counted and rendered in place:
      dropping it would report a shorter history than the device has, the same mistake
      `vault-document.js` refuses to make with entries it cannot parse. A wrong key, a tampered
      blob, a relocated record and a mismatched nonce are one refusal because they mean one
      thing to a reader
- [x] Detect sequence gaps within a `boot_epoch` and surface as "possible missing data" in UI
      (not an error, just a signal) — `app/src/lib/records.js`, and the wording is the whole
      point of the item. Firmware drops a record it cannot deliver rather than buffering it
      (5.6), so a gap is the ordinary outcome of a flaky afternoon; it is set in neutral ink
      between the two rows it sits between, not in `--alarm` and not in rust

> **Three things it would have been easy to over-claim, and what is claimed instead.**
>
> **Across a `boot_epoch` boundary there is no gap.** The counter resets on every boot and
> whether a boot's first record carries 0 or 1 is the firmware's business, which is the same
> reason `sequence.js` says "boot 3, message 412" rather than "412 records". A boundary is
> reported as a restart, which is a true statement about the sequence and asserts nothing about
> what either boot did or did not send. Several boots at once (epoch 3 to epoch 7) is reported
> as several restarts, which is likewise only what the numbers say.
>
> **At the edge of a page there is no gap either.** Only pairs actually held are compared.
> Adjacency to a record that was never fetched is not adjacency, and the "Load older" control
> exists precisely because the client does not hold the whole history.
>
> **A gap is a lower bound, like every other freshness signal here.** A server withholding a run
> of records at the end of the sequence is indistinguishable from a device that stopped
> reporting, which is the asymmetry `last-seen.js` is built around. So the phrasing says records
> are missing and never why, and a test asserts that absence rather than leaving it to review.

> **The screen is `components/DeviceReadings.jsx`, a section on `DeviceDetail` above rename.**
> Readings are what someone opened that page to see; rename, reveal and delete are things done
> *to* a device rather than things it said. It is not the Phase 7 dashboard and does not
> pretend to be: without a schema, a reading is a key and a value, and inventing units would be
> guessing. Rendered only for a `PAIRED` device, and the two exclusions are different
> omissions rather than one: an orphan has no `DEVICE_SECRET` and so no key (`OrphanNote`
> already says its records are unreadable for good), and an unregistered device has the key and
> no server row, so `GET /devices/:id/records` would 404 (`UnregisteredNote` says that). An
> empty readings panel under either would be a second, vaguer way of saying what is already
> said.
>
> **Both timestamps, labelled as two different things**, which 6.4 states as a rule for the
> export and which has to hold on screen first. The arrival time is the server's and leads,
> because the device's own `t` comes from a clock nothing verifies. `t = 0` is the protocol's
> "this device has no clock" and never renders as 1970; a device where every record says so
> gets one line above the list rather than the same line on every row, since it is a property
> of the firmware's access to time rather than of any one record.
>
> **The payload allowlist is 7.2's discipline arriving early.** The CBOR profile has already
> refused tags, byte strings and non-text keys by the time anything reaches the screen, but it
> has not refused a record that is an array or an `r` holding a nested map, because those are
> legal CBOR and illegal payloads. A value that is not a scalar is named and set aside rather
> than rendered as `[object Object]`. Floats are trimmed to seven significant digits for
> display (a half-width float saying 21.4 arrives as 21.399999618530273) and integers outside
> the safe-integer range keep every digit, since the decoder hands those back as `bigint`
> rather than rounding and formatting must not put the rounding back.
>
> Readings keep wire order and are deliberately not re-sorted. Nothing verifies a payload's
> encoding, so a port may sort its keys and the reference encoder in `cbor.js` does; re-sorting
> here would take the choice away from ports that keep a meaningful order and buy nothing from
> the ones that do not. (Found by a probe assertion that assumed otherwise, not by review.)
>
> Verified against a running server with a throwaway probe (since deleted, same pattern as
> every backend pass), 35 checks. Eight records posted through `POST /records` with a real
> browser-derived device: a deliberate four-record gap inside one boot, a two-boot restart, a
> clockless boot, a uint64 reading, a text reading, and one blob encrypted under a foreign key.
> Then: the default order is still ascending; `order=desc` holds the same set reversed;
> `desc` with a limit is the newest page rather than the oldest; `before_seq` walks backwards
> without repeating or skipping a boundary; both bounds together are exclusive on each side; an
> unknown `order` is a 400 rather than a silent default and so is a malformed `before_seq`;
> seven of the eight records open and the eighth refuses *in place* rather than vanishing; the
> gap is found, sized at three and located in boot 1; the restart is a restart and not a gap;
> and `t = 0` reads as no clock. 21 new `node --test` cases in `test/records.test.js`; the
> suite is 150, up from 129.
>
> **Not walked in a browser.** The suite passes, the client builds, and the probe drives the
> same modules the screen imports, but the screens are uncovered as always and no Chrome
> session was available to this pass (the same gap 4.9 recorded). Hand test: sign in, unlock,
> open the device, and check the list renders newest first with the gap note between message 2
> and message 6 of boot 1, the restart note between boot 1 and boot 3, the refused record in
> rust, and "Load older" behaving at a page boundary (the page size is 50, so it needs more
> than 50 records to exercise).

### 6.4 Downloading records

> **There is no server-side export, and the reflex to add one is exactly what the one rule
> exists to catch.** A CSV endpoint has to read the readings to know what the columns are, and
> the server cannot read anything. Export is assembled in the browser out of records 6.3 has
> already fetched and decrypted, and handed to the disk as a `Blob`; no part of it goes back
> over the network, and there is no endpoint to add.

> **A file on disk is outside every guarantee in the design document**, in the same way a
> revealed `DEVICE_SECRET` is (4.6, design 5.3.1). It is plaintext, it is not in the vault, it
> is backed up by whatever the person's machine backs up to, and nothing here can follow it.
> That is a legitimate thing to want and it is not a path to shape apologetically, but the
> cost gets stated at the moment of the export rather than in documentation nobody opens.

- [x] Walk the whole history rather than exporting the page on screen. `GET /devices/:id/records`
      is cursor paginated at 500 (6.2), so an export is a loop over `after_seq` and needs
      real progress: a device reporting every thirty seconds for a year is thousands of round
      trips, and a silent freeze is indistinguishable from a hang
- [x] JSON is the lossless format: per record, `seq`, both timestamps, and the decrypted
      payload fields, plus a header naming the device, the `DEVICE_ID`, the export time and
      the `seq` range covered
- [x] CSV is the format people actually open: one row per record, columns from the union of
      reading keys seen across the whole export, blank where a record did not carry a key.
      Deriving the columns from Phase 7's schema instead becomes possible once schemas exist,
      but the union is what stays correct for a device whose readings changed shape mid-life
- [x] **Two timestamps, labelled as two different things**, never collapsed into one column.
      The device's own `t` from inside the payload is authenticated but comes from a clock
      nothing verifies; the server's `created_at` is when the upload arrived and is only as
      trustworthy as the server. `seq` is the sole authoritative order (design 7.1), so it is
      what the file is sorted by
- [x] Carry 6.3's gap detection into the file rather than leaving it on screen. A CSV whose
      rows run continuously across a `seq` gap is a lie about the data, and it is the artifact
      that outlives the UI that told the truth
- [x] Count records that opened under no key rather than dropping them, the same discipline
      `vault-document.js` applies to entries it cannot parse. After a re-provisioning (8.4)
      the old records are genuinely unopenable, and an export that quietly omitted them would
      report a shorter history than the device has
- [x] Revoke the object URL after the download and hold no copy of the assembled text. It is
      the same "reveal on demand, do not stay revealed" rule 4.6 states for credentials
- [x] Not v1, and worth writing down so it is a decision rather than an omission: an
      **encrypted archive** (the raw blobs plus metadata, openable only with `DEVICE_SECRET`)
      is a real backup format and a different feature. It is worthless in the one flow that
      motivated this (exporting before a delete destroys the vault entry and therefore the
      key), so the decrypted export is the one that earns its place first
- [x] Test: export a device with a deliberate `seq` gap and a record the key will not open,
      and confirm both are visible in the file and not merely in the UI; confirm the row count
      matches an unpaged fetch, so the cursor loop is not dropping a page boundary

> **Three layers.** `app/src/lib/export-records.js` is the format and is React-free and
> crypto-free, so `node --test` reaches it (`test/export-records.test.js`, 15 cases; the suite
> is 166, up from 150). `app/src/lib/export-device.js` is the thin browser half that supplies
> the real fetch and the real decryption and returns the file as a string.
> `components/ExportRecords.jsx` is the "Download" section on `DeviceDetail`, directly under
> Readings and only for a paired device (the same exclusions, for the same reasons).
>
> **The section.** The cost sits above the two buttons in a neutral `.board-note`, not the
> `.alarm` the escape hatches wear: keeping your own readings is an ordinary thing to want and
> the item says not to shape it apologetically, but a cost read after the click is read too
> late. While the walk runs it shows the rust work bar (indeterminate, because the page count
> is unknown until the end and a percentage would be a guess) and a running count of records
> fetched and opened, with a "Stop" link that aborts; leaving the page aborts too. The file
> name is slugged from the vault name, falling back to the `DEVICE_ID`. The text becomes a
> `Blob` and is not kept; the object URL is revoked on the next task, since revoking
> synchronously after `click()` races the download in some browsers. The success line counts
> records that would not open, and says they are in the file marked as unopened.
>
> **The gap and the unopened record reach the file** as a `sequence_note` column
> (and per record in the JSON) and a `status` of `unopened`, worded exactly as the screen
> words them, and the gap is claimed even before a record the key will not open, since `seq`
> is the server's and needs no key.
>
> Decisions this pass made that the items did not: **the CSV defuses text a spreadsheet would
> execute** (a leading apostrophe on text starting with `=`, `+`, `-`, `@`, tab or CR, column
> names included), because a text reading is whatever a device's program chose to say and the
> person opening the file is the one who runs it; numbers are written as numbers and are never
> touched. **The CSV is not lossless and says so**: a missing reading and a null one are both
> blank, whereas the JSON keeps every digit of a uint64 reading (hand-serialised, since
> `JSON.stringify` throws on a bigint) and records a NaN or Infinity, which is how a failed
> sensor read arrives, as `null` plus a `non_finite_readings` entry rather than turning it into
> a lie. A reading whose key collides with a fixed column becomes `reading_<key>`. The walk
> refuses a server that repeats or reorders `seq` rather than looping or emitting a file that
> is not in `seq` order.
>
> **Verified against a running server** with a throwaway probe (since deleted), 15 checks: a
> real device registered and eleven records posted through `POST /siot/records` with a
> two-record gap in boot 1, a restart into boot 2, a clockless record, a uint64 reading, a
> formula-shaped text reading, and one record encrypted under a foreign key. The cursor loop,
> driven through the real `GET /records` at page sizes 1, 3, 4, 11 (an exact multiple) and
> 500, returned the same rows as an unpaged read every time; both files carried the gap, the
> restart and the unopened record in place; the JSON kept every uint64 digit; the CSV defused
> the formula. **Not walked in a browser**: no browser session was available to this pass, so
> the section itself (the button, the progress, the download landing) is a hand test: open a
> paired device, press Download CSV, and check the file and the success line.
>
> A bug found on the way and fixed: `cbor.js` decoded a map with `map[key] = ...`, so a
> device reading named `__proto__` was silently dropped (the assignment sets a prototype, or
> is ignored for a scalar) and the duplicate-key check could never see it. It is now
> `Object.defineProperty`, with a test.

---

## Phase 7 — Dashboard & Schemas

### 7.1 Schema definition
- [x] Define schema JSON shape (field name, type, widget hint) for a device
      `{ v: 1, fields: [{ key, label?, type, unit?, widget, min?, max? }] }` in
      `frontend/lib/crypto/device-schema.js`. Types are `number`, `boolean`, `text`; widgets
      per type are `value`/`graph`/`gauge`, `value`/`toggle`, and `value`. A gauge must carry a
      finite `min < max`. A key is at most 24 characters, matching the firmware's
      `SIOT_READING_NAME_MAX`, since a longer one describes a reading that can never arrive
- [x] Client: form/UI for a device owner to declare a schema at pairing time
      **Deviated: declared on the device page, not during Add device.** Pairing is the one
      moment nothing can be checked: the sketch has not run, so every key is typed from memory,
      and a key off by a character is a field that silently never fills. The Fields section on
      `DeviceDetail` (`components/DeviceFields.jsx`) starts from the keys the device has actually
      sent ("Describe them") and still lets a key it has not sent yet be added by name, which is
      also what an unregistered device gets. Adding the same form to `AddDevice` later is cheap
      if the pairing-time moment turns out to matter
- [x] Store schema encrypted in vault alongside device secret
      As `schema` on the device's vault entry, absent when there is none. `setDeviceSchema` is an
      ordinary vault write like a rename, re-reading the vault first, and like a rename it
      touches nothing else on the entry, so it survives re-provisioning

> Declared fields already change the Readings section, ahead of 7.3: a field's label replaces
> its key (the key stays on hover), its unit follows the value, declared fields come first in
> the order the schema lists them, and a value that is not its declared type is shown as what it
> is with "Declared as a number" beneath it rather than hidden or coerced. Widget hints are
> stored and not yet drawn; the section says so.

### 7.2 Schema validation (untrusted input)
- [x] Write strict allowlist validator for schema field types before ever rendering
      Two entry points: `normaliseSchema` on read (tolerant per field, dropped fields counted and
      surfaced on Devices, the same rule `normaliseVaultDocument` applies to entries) and
      `buildSchema` on write (strict, names the field and the reason). `setDeviceSchema`
      validates again at the last point before sealing, so a caller that skips the form's check
      still cannot write something a reader would discard
- [x] Reject/sanitize anything outside the allowlist
      Unknown properties are never carried through, so no later renderer can trust a field
      because it "was in the schema". Labels and units are cleaned of invisibles and bidi
      overrides (`display-text.js`, now shared with device names). A key is refused rather than
      cleaned, because a rewritten key no longer matches what the device sends. A schema with a
      `v` this client does not know reads as none rather than being guessed at as v1. A broken
      schema costs its fields, never the device entry holding it
- [x] Confirm no path renders raw HTML or uses `dangerouslySetInnerHTML` from schema data
      Nothing in `frontend/app/src` uses `dangerouslySetInnerHTML` or `innerHTML` at all. Every
      schema string reaches the DOM as a React text child or a `title`, and widget names are
      looked up in fixed tables rather than used as class names or component names
- [x] Test with a deliberately malicious schema payload (script tags, unexpected types) — confirm it's inert
      `test/device-schema.test.js`, 14 cases: markup in keys and labels survives only as text,
      `dangerouslySetInnerHTML`/`onclick`/`style` properties are stripped, `__proto__`,
      `constructor`, `toString` and object-valued types are refused, prototype pollution is
      checked for, and every value left standing is a string or a number

> **Walked against fixed props, not a live vault.** A throwaway page (since deleted) rendered
> Readings and Fields with a stored schema and a mismatched value, and the describe, add-by-name
> and refuse-to-save paths were clicked through in the browser; that pass caught a crash in the
> form's change detection. The save itself (re-read, `PUT /vault`, reload) is the same shape as
> rename and has not been run against a server from this screen: Docker was not running.

### 7.3 Widget rendering
- [x] Build `Graph` widget (time series from decrypted records)
      Hand-drawn SVG, no chart library. **Spaced by record, not by time**: `seq` is the only
      order the client trusts, the arrival time is the server's and the device clock is
      unverified, so neither places a point; the two ends are labelled so the span is still
      legible. The line breaks, with a dashed mark, at a gap, a restart, or a record that would
      not open, because a line drawn across missing records is a claim about readings nobody
      has. A value of the wrong type is counted and left off rather than coerced
- [x] Build `Gauge` widget
      A half dial over the declared `min`/`max`. A value outside it pins the needle to the end it
      passed and the panel says so in words; otherwise the gauge would show the limit as the
      reading
- [x] Build `Toggle` widget (for actions: write-back to a device is Phase 11's `device_command_key` channel, not this phase; the widget renders state here and defers sending to 11.5)
      Drawn in ink, not olive, with no pointer and no focus, since it cannot be pressed, and
      captioned "Switching it from here is not built yet"
- [x] Auto-render dashboard from schema + decrypted records, no per-device hardcoding
      **Deviated: per device, not a cross-device dashboard.** A Dashboard section on
      `DeviceDetail`, above Readings, one `.record` row per declared field
      (`components/DeviceDashboard.jsx`). What each panel may claim is decided in
      `app/src/lib/dashboard.js`, which `test/dashboard.test.js` covers (16 cases). Widget hints
      are looked up in a fixed table; an unknown one draws as a plain value. Every value is the
      newest among the records loaded on the page and is dated by arrival, never called
      current, for the reason liveness never says "offline". A cross-device overview would mean
      fetching and decrypting every device's records on the list page, and nothing yet asks
      for it

> **Walked against fixed props, not a live vault**, same as 7.1/7.2: a throwaway page (not
> committed) rendered every widget with a gap, a restart, a refused record, an out-of-range
> gauge, a mismatched latest value and a field the records never carried, at desktop and phone
> width. That pass caught clipped scale labels, breaks too narrow to see, and a gauge that grew
> to the full column on a phone. The dev server's self-signed certificate stops both browsers
> available to the session at the warning page, so the real screen was not opened.

### 7.4 Layout
- [ ] Drag-and-drop layout library integration (e.g. `react-grid-layout`)
> Deliberately not built. The dashboard is one 560px column on a device's own page (7.3), so
> a two-dimensional grid has nowhere to put a second column, and a dependency that size buys
> nothing a list order does not. Worth revisiting only if a cross-device dashboard is built,
> which is where a grid would have room to mean something.
- [x] Persist layout as part of vault data (encrypted)
      **The layout is the schema's field order**, already sealed in the vault on the device
      entry, so there is no second layout document to keep in step with the fields it
      arranges. Fields rows have Up and Down beside Remove (offered only where there is
      somewhere to move to); saving is the same vault write as any other field change.
      Clicked through against fixed props, not saved against a server

> Phase 7 has no backend-only slice: a schema is just vault contents (`PUT`/`GET /vault`,
> already done in Phase 3), and validation/rendering are entirely `frontend/app/` concerns.
> Skipped in a backend-only pass for that reason, same as the frontend items in 4.x and 6.3 —
> not because anything here turned out wrong, just nothing left to build without touching
> `frontend/`.

---

## Phase 8 — Inter-Device Grants

### 8.1 Grant creation — client
- [x] UI: pick Device A (granted) and Device B (source), with an explicit warning that this grants access to B's full history, past and future, and that revocation only affects future data
      A Grants section on B's own device page (`components/GrantAccess.jsx`), so B is the page
      and only A is picked, from the account's other paired devices. Shaped like Delete: not
      armed by default, "Review the grant" arms it, choosing a different recipient disarms it.
      The armed panel names both devices and states, above the button, that the whole history
      is opened, that there is no revoking short of re-provisioning B (and the past stays
      readable regardless), and that A gets read access only, never B's signing key. The
      section also lists which devices already hold a grant on B, by asking
      `GET /devices/:id/grants` of each other paired device (the server already knows this,
      design 13.1)
- [x] Decrypt `device_B_data_key` from vault
      Derived from B's `DEVICE_SECRET` as raw bytes (`deriveDeviceDataKey` already returns
      them), zeroed once sealed, in `app/src/lib/grant-access.js`
- [x] Re-encrypt it under `device_A_data_key` with AAD `"grant/v1" || DEVICE_ID_A || DEVICE_ID_B`
      `lib/crypto/grant.js` (`sealGrant`/`openGrant`), 60 bytes as nonce || ct || tag, matching
      the server's `GRANT_BLOB_BYTES`. `test/grant.test.js`, 9 cases, including that the opened
      key decrypts a record B sealed. `docs/protocol.md` describes the blob for 8.3 firmware
- [x] Upload grant blob
      `createGrant` in `api.js`; `/grants` added to `API_PATHS`

> Walked against fixed props (picker, armed panel, way out), not against a server: the grant
> has not been created end to end from this screen, same gap as 7.1's save.

> Since run end to end: a grant created from this screen against the dev server opens and reads
> (see 8.3).

### 8.2 Grant storage — server
- [x] `grants` table: id, device_a_id, device_b_id, ciphertext, created_at — migration `1785650000000_grants.js`. Deliberately **no** uniqueness constraint on `(device_a_id, device_b_id)`: design 9.3 says old data must stay readable by A forever, which depends on A being able to fetch the grant that wrapped the *old* `device_B_data_key` after B rotates; upserting on re-grant would destroy that row. Multiple grants per pair, one per key epoch, newest first
- [x] Route `POST /grants` (authenticated, must own both devices or have rights — decide policy) — `src/routes/grants.ts`. **Policy decided:** must own both. There is no cross-user device-sharing primitive anywhere else in the design or roadmap, so a grant between two different users' devices has no authorization to check yet; this is the policy to revisit if that changes. Ownership of both devices is checked in one query (`select ... where owner_user_id = $1 and device_id in ($2, $3)`, `rowCount !== 2`), not two, so there is no window between checking A and checking B for either to change hands
- [x] Route `GET /devices/:id/grants` for a device to fetch grants targeting it — public, not session-authenticated, registered alongside `POST /records` outside `requireSession`'s scope: Device A's own firmware polls this (design 9.3) and holds no session. Design 13.1 already lists "which devices hold grants on which others" as metadata the server is acknowledged to see, so an unauthenticated read of opaque ciphertext scoped by a 128-bit `device_id` adds no new leak beyond that

> Verified by hand: two accounts, three devices (two owned by account 1, one by account 2).
> Account 1 granting between its own two devices succeeds (201); account 1 naming account 2's
> device as either side is rejected (403); an unauthenticated create is rejected (401); issuing
> a second grant for the same device pair leaves both rows queryable rather than overwriting,
> newest first; and a device with no grants targeting it reads back an empty list rather than
> an error. No automated test; same gap as the rest of `backend/`.

### 8.3 Grant consumption — device
- [ ] Device A firmware: fetch grants where it's the recipient, decrypt with its own `device_data_key`
- [ ] Use resulting `device_B_data_key` to decrypt B's records fetched from server
- [ ] Test: A can read B's historical + live records without any always-on relay

> **Built; the three items wait on a board.** The blocker was that `GET /devices/:id/records`
> needs a session and a device has none. **Decided (design 9.4):** a new public route,
> authenticated by A's Ed25519 signature over a single-use server challenge, the source id and
> the page bounds, and authorized by the grant row (A, B). A challenge rather than a timestamp
> because a device may have no clock; it is stateless to issue. The route serves B's whole
> history, since 9.2 already says a grant covers it. `routes/granted-read.ts`, 11 tests in
> `backend/test/granted-read.test.ts`, byte layout in `docs/protocol.md`.
>
> Firmware: `readGranted` / `readGrantedLatest` in `firmware/SIoT/`, example `GrantReader`.
>
> **Verified without hardware:** a grant made from the real UI was opened by a script playing
> device A with the shipped client crypto and the protocol's signing layout, against the dev
> server: 403 before the grant, then the source's three readings opened, the source's
> notification not (another key), nothing new readable after rotation, and 403 once the source
> was deleted.
>
> **The firmware logic was also run, on a PC rather than a board:** `SIoT.cpp` compiled in WSL
> against mbedTLS 3.6, libsodium and TinyCBOR, with stand-ins for the Arduino HTTP, TLS and
> NVS classes, against the dev server. Its uploads opened with the browser's keys; a reader
> walked a source's history, took the newest reading past a notification, got `NoGrant`
> without a grant, and read both key epochs after a rotation and a new grant; a command was
> received and acked. **Not compiled for the ESP32** (the toolchain would not download in
> reasonable time), so this says nothing about that build, memory use, `HTTPClient` or
> `WiFiClientSecure`.
>
> **Open, found while writing this:** every grantee of B holds the key B's records are checked
> with, so a second grantee working with the server could forge records "from B" to A. Closing
> it means the grant also carrying B's public key and A verifying signatures (design 9.4).

### 8.4 Revocation flow
- [x] UI messaging: "revoke" = rotate B's `DEVICE_SECRET` via re-provisioning, old data stays readable by A forever
      The Grants section says a grant "cannot be withdrawn, only outrun" and links to rotation
      (also offered with no grantees, as the remedy for a secret that may have been copied).
      The rotation screen names each grantee and states that it keeps everything up to now and
      reads nothing after, before anything is sent
- [x] Re-provisioning flow reuses the Phase 4 tool with a new `DEVICE_SECRET`, updates vault entry, old grants naturally stop covering new data — the device's name should survive the rotation, since it is the same physical thing in the same place
      `screens/RotateSecret.jsx` at `/device/<id>/rotate`, a `Plate` reusing the Phase 4 serial
      session. **Decided: the device keeps its `DEVICE_ID`**, so name, fields and grant rows
      stay attached, and the server rebinds the row's `sign_pub` with the new
      `POST /devices/:id/rotate`, which answers `through_seq`: every record accepted under the old
      key is at or below it. That route **requires the account password**, the way
      `/change-password` does and on its throttle: a session alone would let a cookie thief
      who also controls a grantee (which holds the data key, never the signing key) rebind the
      signing slot and forge records that decrypt, the exact thing the 5.1 split prevents.
      `POST /records`' compare-and-swap now also requires the `sign_pub` it verified against,
      so a rotation and an upload serialize on the row and no old-key record lands above the
      boundary. The vault entry keeps each retired secret with its `through_seq`
      (`retired`), and Readings and the export pick the key per `seq` (`secretForSeq`,
      `app/src/lib/record-keys.js`), so the owner's history stays readable. Order, chosen by
      what each failure leaves: new secret into the vault as `pending`, rebind, promote, write
      the board; a retry reuses a pending secret rather than minting another, and a failed
      board write offers "Write to board again". Only the board the device already runs on is
      accepted (a blank or foreign board is refused, no override): a different board restarts
      its sequence below what the server has accepted. Rotation without a board (for
      revealed-credential hardware) is not built. 9 new tests in
      `test/device-rotation.test.js`

> **Since run end to end, with a fake board** (2026-12-04, see the note under Open Risks): the
> rotation kept the id, wrote a new secret, refused an upload under the old key (401), accepted
> the new one, and the old readings still opened. A real board has still not been written.
>
> Earlier: **Not run end to end.** Docker was not running, so neither the route nor the screen has
> touched a server; the backend typechecks, and the screen was looked at with fixed props,
> which caught it claiming "no device holds a grant" when the check had merely failed. A board
> is needed for the write. 8.3 firmware consuming grants should try every grant row for a
> source, newest first: after a rotation there is one per key epoch.

> 8.1, 8.3, and 8.4 are `frontend/app/` and Phase 5 firmware work (grant creation UI,
> device-side grant consumption, re-provisioning UI) and were left for sessions that touch
> those, same reasoning as everywhere else in this pass. 8.2 is done and independently
> testable via `POST /grants` and `GET /devices/:id/grants`.

---

## Phase 9 — Hardening & Extras (post-MVP)

### 9.1 Browser extension

> Moved to **Phase 12**, which expands it. The five items that were here are all in 12.3 and
> 12.4; this heading stays so existing "9.1" references still land somewhere.

### 9.2 Widget plugin sandbox
- [ ] Sandboxed iframe/Worker execution model
- [ ] `postMessage`-only communication contract
- [ ] Confirm plugin never receives raw key material, only decrypted display values

### 9.3 Certificate rotation plan
- [ ] Decide: backup pin, intermediate pinning, or accepted re-provisioning (Section 15.1)
- [ ] Implement chosen approach in firmware library

### 9.4 Constant-rate uploads (optional per device)

> Design 13.2. A setting that hides packet timing from the server: the device sends a constant
> stream, carrying real data when there is some and a heartbeat when there is not. A heartbeat is
> encrypted, sequential and timestamped, so the same stream shows a reader that records are being
> delayed or withheld.

- [ ] Decide the intervals and the fixed record size on offer, and the power and storage cost of each. A small set of choices, so an unusual interval does not identify a device
- [ ] Decide where it is set: in the sketch, or from the dashboard (which needs Phase 11, and the act of changing it is itself visible)
- [ ] Define the heartbeat record (timestamp, type marker inside the ciphertext only) and the padding, and publish both in `docs/protocol.md` with vectors
- [ ] Pad heartbeats, readings, notifications and instructions to one ciphertext size, large enough for the largest real payload so a heartbeat looks like data or an instruction. Anything larger is refused. The current ceilings are 1024 bytes for an instruction and 4 KiB for a record, and the firmware's buffers have to fit whatever is chosen
- [ ] Firmware: send on a timer that data never moves. Real data waits for a slot (alerts included), bursts never raise the rate, retries add no data-dependent traffic, and heartbeats draw `seq` from the same counter as everything else
- [ ] Client: leave heartbeats out of readings, dashboard and notifications without reporting them as gaps or unopenable records; decide how the export treats them
- [ ] Client: report a missing counter, a stale newest record (against the browser's own clock, not the server's arrival time) and a timestamp hole across a reboot. Worded as a signal, never as blame on the server or the device
- [ ] Decide where a device gets a clock the server cannot steer (plain NTP is unauthenticated), and what is claimed for a device with none
- [ ] Decide whether a command cites the newest `seq` its sender saw, with the device refusing old ones (design 13.2; the open decision in 11.3)
- [ ] Client: stop assuming the newest page holds recent alerts (10.4 reads 50 records per device, which a fast constant stream fills with heartbeats)
- [ ] Test: from the server's side, a run with events and a run without are indistinguishable in size, count and schedule

### 9.5 Flash encryption documentation
- [x] Write hardening guide: enabling ESP32 flash encryption + secure boot fuses
      `docs/hardening.md`. **Writing it found that the item as stated would not protect the
      secret**: ESP32 flash encryption leaves NVS partitions out, and `siot` is NVS, so a board
      with only the flash-encryption and secure-boot fuses burned still holds `DEVICE_SECRET`
      in plaintext. The guide says so at the top, design 6.2 and 13 are corrected, and the
      firmware half is the new item below. It also states what release mode costs this
      project's own flow (no re-provisioning, no rotation, no `SIOT ERASE`, no sketch updates,
      since all of those are serial flashes), why a provisioned board must be provisioned again
      as a new device rather than with its old secret (a lost `boot_epoch` reuses nonces), and
      that none of it can be enabled from the Arduino IDE. Written from the ESP-IDF
      documentation, **not tried on a board**
- [x] Clearly document irreversibility
      At the top of the guide, in the mechanisms table, and at the last step
- [ ] Firmware: NVS encryption for the `siot` partition. An `nvs_keys` partition taken from the
      end of `spiffs` (never by moving `siot`), and both the provisioning listener and the
      library opening `siot` through `nvs_flash_secure_init_partition` instead of plain
      `Preferences`. Needs an ESP-IDF build and a board to verify on, and a spare board for
      the fuses

---

## Phase 10 — Device Notifications

> **The number is not the order.** This depends on Phase 6 (records) and Phase 7 (dashboard)
> and on nothing in Phases 8 or 9, so it can be built as soon as those two are done. It is
> numbered 10 because renumbering would invalidate every "Phase 9" reference already in
> `CLAUDE.md`, the design document and the code comments.

A device raises an event its owner should see: a door opened, a tank is low, a battery is
about to die. It arrives in the dashboard saying which device it came from, and the server
learns nothing it did not already know.

### 10.0 The three decisions this rests on

Read these before ticking anything below. Each one is a place where the convenient design is
the wrong one, and the reasons are not recoverable from the task list.

**A notification is a record, not a new kind of thing.** It goes up through `POST /records`
with the same Ed25519 signature, the same `seq` monotonicity, the same nonce construction, and
the same three server checks from design 7.4. There is no notification endpoint, no
notifications table, and no server-side schema change. That is not minimalism for its own
sake: a second upload path is a second place for the checks to be subtly weaker, and "the
alert path skipped the signature check because it needed to be fast" is exactly the kind of
mistake this project's one rule exists to catch.

**The record type stays inside the ciphertext, never on the wire.** Design 7.3's AAD carries a
`record_type` byte, and `src/lib/wire-format.ts` currently pins it to the constant
`RECORD_TYPE_V1 = 0` (see the 6.1 note for why it is a constant rather than a field). It is
tempting to give notifications their own value there. **Do not.** The AAD is authenticated, not
encrypted, so a distinct type in it tells the server "this upload is an alert" — and a smoke
alarm, a door sensor or a panic button emitting a *distinguishable* record at a known moment is
a labelled event log, which is precisely what Section 5.5 refuses to let device names become.
The type goes in the encrypted CBOR payload beside the reading fields. The AAD keeps its
constant.

  The cost is real and has to be accepted, not worked around: **the server cannot tell a
  notification from a temperature reading**, so it cannot selectively notify anyone. Delivery
  is 10.4 and it is poll-based for that reason.

**A symmetric key that can write can also read.** "Notification write key" implies a key that
posts alerts without being able to read them back, and AES-GCM cannot do that: one key, both
directions. This does not matter in v1, because the writer is always the device, and the device
already holds `DEVICE_SECRET` and can derive every key in its own hierarchy — a write-only key
would be a lock on a door it already has the key to. It starts to matter the moment the writer
is *not* the device (a script, a webhook, a third-party service posting to someone's
dashboard), and that needs asymmetric encryption to a per-device public key whose private half
lives in the vault. Out of scope here, written down so it is a known boundary rather than a
surprise discovered by someone building it.

### 10.1 The notification key

- [x] Derive `device_notify_key` via HKDF from `DEVICE_SECRET`, info=`"siot/device/notify/v1"` — the third label alongside `"siot/device/data/v1"` and `"siot/device/sign/v1"` in `HKDF_INFO`, and like those two it is a wire format shared with every firmware port, not an internal name. Unique per device by construction, since `DEVICE_SECRET` is
- [x] Add it to `deriveDeviceKeys` in `frontend/lib/crypto/device.js` and to the ESP32 library's boot derivation, in the same commit (derived into `notifyKey_` at `begin()`, unused until 10.2; compiles for esp32, not yet run on a board) — a label that exists on one side only is a device whose notifications nothing can open
- [x] Unit test: the notify key differs from the data key derived from the same secret, and both are reproducible (`device.test.js`, with the command key; suite is 192)

> **Why a separate key at all, when `device_data_key` is right there.** Grants (design 9.3)
> wrap one key to hand one device's data to another. With a single key per device, a grant is
> all-or-nothing: sharing a door sensor's alerts means sharing its full open/close history.
> Two keys make "alerts only" and "readings only" expressible. If Phase 8 is ever cut down to
> a single grantable key, this separation loses its justification and should be revisited
> rather than kept out of habit.

### 10.2 Sending — device side

- [x] Extend the CBOR payload shape with a notification record: type marker, a short message, a severity from a fixed small set, and the device's own timestamp — all *inside* the encrypted payload (client half: `buildNotificationPayload` in `frontend/lib/crypto/notification.js`. Shape is `{ t, type: "notification", severity, message }`; severities `info | warning | alert | critical`; message bounded at 120 UTF-8 bytes)
- [x] `siot.notify(severity, message)` in the ESP32 library, encrypting under `device_notify_key` and signing with the same Ed25519 key ordinary records use (`SIoTClient::notify` and `buildNotification` in `firmware/SIoT/`; severity is `SIoTSeverity`. Compiles for esp32, **not yet run on a board**)
- [x] Notifications and readings share one `seq` sequence, not two — `seq` feeds the nonce (design 7.2), and two counters over one key is nonce reuse waiting to happen. This is the single most dangerous thing to get wrong in this phase (both call one `sealAndSerialise` with `seq` allocated from the single `msgCounter_`, so the nonce, AAD and signature are one code path; the only differences are the payload and the key)
- [x] Bound the message length in the library, not just in the UI: a device that can emit an arbitrarily long ciphertext lets its own payload size leak what it is saying (JS library and firmware both enforce 120 bytes; the firmware refuses with `PayloadTooLarge` before it consumes a `seq`. Bounding is not padding: a fixed-size payload is a separate decision)
- [x] Test: a notification and a reading uploaded from one boot are accepted, in order, with no `seq` collision Verified on a real ESP32 against a local server: a reading, a notification and a second reading from one boot landed at consecutive `seq` values (msg_counter 0, 1, 2), and the browser-side `openAnyRecord` opened them as reading, notification ("Door left open", alert) and reading

### 10.3 Reading — client side

- [x] Decrypt records with both `device_data_key` and `device_notify_key` and sort by the type marker inside the plaintext — a record that opens under neither is surfaced the way 6.3 surfaces a gap, as a signal rather than an error (`openAnyRecord`: data key first, notify key second, throws if neither so the caller counts it unopened. Now wired in through `openRawRecord` in `app/src/lib/record-keys.js`, the one opener the Readings hook, the export and the notification poll share; the key ring derives both keys per secret. A notification sits in its device's Readings list at its own `seq`, so it never reads as a gap; the dashboard steps over it without breaking a graph; the export gives it status `notification` and, in CSV, two columns added only when one exists)
- [x] Validate the decrypted notification against a strict allowlist before rendering, the same discipline 7.2 applies to schemas. The vault is authenticated and the record is signed, so this is not about tampering; it is that a device is a program someone wrote, and the dashboard renders whatever it says (`validateNotification`: rebuilds three members from checked values, strips controls and bidi, returns null for anything else; hostile-content test included. 7 tests, suite is 208)
- [x] Show which device each notification came from, by joining `DEVICE_ID` to the vault name through the existing `device-list.js` join — the server never learns the name, and a locked vault shows notifications attributed to a bare `DEVICE_ID`, the same honest degradation design 5.5 already accepts everywhere else (`components/Notifications.jsx` on Devices, named from the same `useVaultDevices` join the list uses; a nameless device shows its short `DEVICE_ID`. The list only exists with the vault open, since opening the records needs the secrets anyway)
- [x] Order by `seq` within a device and by arrival time across devices, and say which is which — cross-device ordering uses the server's timestamps and is therefore only as trustworthy as the server (`mergeNotifications` in `app/src/lib/notifications.js` is a k-way merge, not a sort: each device's list is consumed in `seq` order and only the choice of which device goes next looks at arrival time, so a lying server can shuffle between devices and never within one. The section lede says which order is which)

### 10.4 Delivery and read state

- [x] v1 is **poll on open, and poll while open**. No push, no email, no SMS. Follows directly from 10.0: the server cannot tell a notification from a reading, so it has nothing to trigger on (`lib/use-notifications.js`: every paired device's newest page each minute, paused while the tab is hidden and refreshed when it is shown. Every paired device is polled alike, so the request pattern does not say which devices are the alerting kind. Recent only: a notification older than its device's newest 50 records is not counted here)
- [x] Unread state lives in the **vault**, not the server — a per-device high-water `seq` of "seen up to here", marked read by an ordinary vault write with a version bump, exactly like a rename. "This account read the smoke alarm alert at 03:12" is not metadata to hand over in exchange for saving a round trip (`markNotificationsSeen` in `vault-document.js`, stored as `notifications_seen_through`; it only moves forward and returns the same document when it would not, so a stale tab cannot un-read anything and an unchanged mark costs no write. An unparseable mark reads as absent, which errs towards unread)
- [x] Surface the count of unread notifications in the dashboard shell, derived client-side after decryption (in the Notifications heading on Devices and as "N unread notifications" on the device's row, shown only when nonzero. Deliberately not in the `TopBar`, which has exactly one control and no state)
- [x] Never phrase a quiet device as "no alerts": the same rule as liveness in 4.8. A withholding server and a device with nothing to say are indistinguishable from the client (`describeUnread`; a test asserts the absence of "no alerts")

> 10.3 and 10.4 are covered by `test/notifications.test.js` (12 cases, suite is 245) and the app builds. **Not walked in a browser against a server**: the list, the poll and "Mark as read" have not touched real records yet.

> **The push question, deliberately left open.** Real push is possible without breaking the one
> rule, and it is worth knowing the shape before anyone reaches for the shape that does break
> it. The server sends a **content-free** Web Push on *every* record arrival, for any device the
> account owns; the client wakes, fetches, decrypts, and decides whether anything is worth
> showing. That leaks nothing new, since the server already sees every upload land (design
> 13.1). The cost is that a sensor reporting every thirty seconds wakes the client every thirty
> seconds. The version that *is* forbidden, and that will look reasonable to whoever builds
> this: letting the server push only when a notification arrives, which requires it to be able
> to tell, which requires 10.0's second decision to be reversed.
>
> The planned mobile app (Phase 13) takes a different route and polls the server itself, with
> no push service in between.

### 10.5 Sending from the dashboard (not v1)

- [ ] Decide whether a notification can originate anywhere other than a device. If yes it needs the asymmetric scheme from 10.0's third decision, and that is a phase of its own rather than an item here

---

## Phase 11 — Device Commands (Dashboard → Device)

> **The number is not the order.** Depends on Phase 4 (device identity — the vault already
> holds `DEVICE_SECRET` for every owned device) and, for anything beyond a bare protocol, on
> Phase 7's schema-driven dashboard (7.3's `Toggle` widget stub is the UI half of this). Nothing
> in Phases 8, 9 or 10 blocks it.

Every channel so far only lets a device speak and the dashboard listen. This is the other
direction: a device owner presses a control and the device picks it up and acts on it. The
server still never sees a plaintext instruction, and it still cannot forge or replay one
undetected.

### 11.0 The decisions this rests on

Read these before ticking anything below, the same way 10.0 has to be read first for
notifications. This is not that phase run backwards; the direction reversal changes every
answer.

**Commands need their own endpoints; they cannot ride on `POST /records`.** Notifications reuse
that route because the device stays the writer in both directions — the only thing that changed
was what the ciphertext meant. Here the *browser* is the writer, so there is nothing to
disguise a new use for. This is closer in shape to grants (design 9): a write path the owner's
session calls, and a read path the device polls.

**The key is a new label, not new machinery.** 10.0's third decision needed an asymmetric
scheme because a notification's writer might not be the device and so might not hold
`DEVICE_SECRET`. A command's writer is always the device's owner, and the owner's browser
already holds `DEVICE_SECRET` for every device in its own vault — it minted the secret in the
first place (4.1). So `device_command_key`, a fourth HKDF label off `DEVICE_SECRET`
(`"siot/device/command/v1"`, alongside data/sign/notify), is symmetric, and both sides can
already derive it from something they both legitimately hold. No public-key scheme, no new
device identity, no vault change beyond one more counter (below).

**Nonces are random here, and that is a deliberate reversal of 7.2's rule, not an oversight.**
7.2 rules out random nonces because the ESP32 is the encrypting party at boot with no
trustworthy RNG state, uploading forever. Here the *browser* encrypts, `crypto.getRandomValues`
is exactly the CSPRNG a device can't be trusted to have, and command volume is a person pressing
a button, not a sensor looping. Same reasoning Section 1.3 already used for wrapping
`vault_key`: a key used rarely gets a random IV, a key used forever gets a counter. A
counter-based nonce on the write side would need a monotonic value surviving across tabs,
machines and sign-ins — a second `vault_version`-shaped problem, for no safety this key's
actual usage pattern needs solving.

**Replay defense lives inside the ciphertext, not the nonce or the AAD, because the failure mode
is physical, not stale data.** A replayed vault write is stale *data* and 3.2's rollback warning
is a proportionate answer to that. A replayed command is a physical action repeating — "unlock"
firing twice is worse than anything a warning banner fixes after the fact. So every command
plaintext carries its own `command_seq`, sourced from a per-device counter kept **in the
vault**, next to `secret` and `name`, bumped by an ordinary vault write under the existing
`vault_version` compare-and-swap — two tabs racing to send a command get the same 409 recovery
path every other concurrent vault write already has. The device persists the highest
`command_seq` it has executed, the same way it persists `boot_epoch`, and refuses anything at or
below that mark. The AAD stays small — `version || DEVICE_ID || a command-class byte` — because
ordering doesn't drive the nonce the way it does for records, so it doesn't need to live where
the server can see it.

**A command's authenticity is the AEAD tag; its authorization is the session, not a device
signature.** The server can't verify content (it can't decrypt), so the one thing worth
checking at write time is exactly what `POST /grants` already checks: does this session own the
target device. Trust in the content comes from the tag — forging a valid command without
`device_command_key` is exactly as hard as forging a vault entry without `vault_key`.

**Delivery is at-least-once, and firmware has to be designed for that, not around it.** A lost
ack means the same command is fetched again. The `command_seq` mark stops it being *executed*
twice only if the mark advances before the side effect fires, which is a firmware ordering
choice, not something the protocol can guarantee. The schema (7.1) should steer device authors
toward commands that are idempotent by construction: "set target state to X" survives a
duplicate for free, "toggle" or "increment" does not. A widget that only offers the first kind
is cheaper than asking every sketch author to get this right unassisted.

**Scope is owned devices only, and that is not a placeholder.** A command needs
`device_command_key`, derivable only from `DEVICE_SECRET`, which a grant (design 9) never
shares — grants carry `device_data_key` and are read-only by design (9.1). Commanding a device
you were only ever granted *read* access to would be a new grant type with a materially larger
blast radius (a compromised co-tenant could now actuate, not just observe) and is a decision for
its own phase, not an item folded in here.

### 11.1 The command key

- [x] Derive `device_command_key` via HKDF from `DEVICE_SECRET`, info=`"siot/device/command/v1"`
      — the fourth label in `HKDF_INFO`, added to `deriveDeviceKeys` in
      `frontend/lib/crypto/device.js` and the ESP32 library's boot derivation in the same
      commit, same discipline 10.1 already states for the notify key
- [x] Unit test: distinct from `device_data_key`, `ed25519_seed` and `device_notify_key` derived
      from the same secret; reproducible from the secret alone

### 11.2 Sending — dashboard side

- [x] Add a per-device `nextCommandSeq` counter to the vault document (`vault-document.js`),
      next to `secret`/`name`; sending a command reads it, bumps it, and writes the vault before
      posting the command, so a 409 from a concurrent vault write is recoverable the same way
      every other vault mutation already is
- [x] Encrypt `{ command_seq, type, args }` under `device_command_key` with a random 96-bit
      nonce, AAD `version(1B) || DEVICE_ID(16B) || command-class byte`
> Client half done in `frontend/lib/crypto/command.js` and `reserveCommandSeq` in
> `vault-document.js` (counter starts at 1, since a fresh device's mark is 0; `addDevice`
> seeds it; a corrupt value resets to 1 on read). `postCommand` in `app/src/lib/api.js` is the
> wire call; nothing calls it until the Toggle widget (11.5). The device's side of the format
> is exercised by `decryptCommand` in tests, 9 cases, suite is 201. The command-class byte is
> `0x01`, the only class in v1.

- [x] Route `POST /devices/:id/commands` (session-authenticated, owner-scoped like
      `POST /grants`): store ciphertext, nonce, and a server-assigned monotonic per-device
      cursor used only for delivery ordering and pruning (11.4) — never bound into the AAD,
      since it is a convenience for the server's own bookkeeping, not a security property.
      `src/routes/commands.ts`. **The cursor is `device_commands.id`, a bare bigserial, not a
      second per-device counter**: a bigserial is already globally monotonic, which is
      monotonic per device for free, so there is nothing to keep in sync with anything else
- [x] Test: posting to a device you don't own is rejected the same way `POST /grants` rejects it
      — verified by hand, see the note below

### 11.3 Receiving — device side

> **The backend half of the first bullet is done; the device-side half is not.** `GET
> /devices/:id/commands` (`src/routes/commands.ts`, registered public alongside `recordRoutes`
> and `deviceGrantRoutes` since a device holds no session) exists and is verified below. What is
> unticked is everything that needs `device_command_key` and NVS, none of which exists yet: that
> is firmware work (`firmware/SIoT/`), out of scope for a backend-only pass the same way 11.1's
> key derivation is.

- [x] `SIoT` library: poll `GET /devices/:id/commands` (public, unauthenticated by session, same
      shape as `GET /devices/:id/grants` — the device holds no session either) `SIoTClient::pollCommands(handler)` in `firmware/SIoT/`. Compiles for esp32 and is **not yet run on a board or against a server**
- [x] Decrypt each with `device_command_key`; discard anything that fails to open — a stranger
      polling this endpoint can't produce a valid one, so a failure here means corruption, not
      an attack worth alarming on (AAD and plaintext layout match `frontend/lib/crypto/command.js`; anything that does not open is skipped and acked)
- [x] Compare the decrypted `command_seq` against a persisted high-water mark (new NVS value,
      alongside `boot_epoch`, in the `siot` partition for the same reason that one is); skip
      anything at or below it, and persist the new mark **before** running a side effect the
      sketch's own action can't otherwise make safe to repeat (NVS key `cmdseq` in the `siot` partition; committed and read back before the handler runs)
- [x] Test: a re-delivered ciphertext (ack never landed) is skipped the second time; a tampered
      ciphertext (flipped bit) is discarded, not executed Verified on a real ESP32: commands 1 to 4 each ran once; a freshly encrypted replay of an already-run `command_seq` was skipped, before and after a reboot (the mark survived in NVS); the acked queue was pruned to empty. **A tampered ciphertext was not tested on hardware**, only the replay half; the tamper half is covered by `test/command.test.js` on the JS side

> The device half exists as code but is unverified end to end. A hardware test would be: queue a
> command from a script using `encryptCommand`, run `pollCommands`, confirm the handler fires once,
> reboot, re-queue the same ciphertext, and confirm it is skipped. That is the unticked test above.
> Deviations worth knowing: the device acks the highest cursor it *saw*, including commands that
> would not open or were at or below the mark (they are consumed either way, and leaving them
> queued would redeliver them forever); the JSON is scanned for `"cursor"`, `"nonce"` and
> `"ciphertext"` by key rather than parsed, which depends on the server emitting them as flat
> strings; and the three working buffers are heap-allocated because ~3.7 KB on the 8 KB loop
> task stack alongside TLS state was too tight to trust.

> **Open decision: command freshness** (ask the project owner before deciding, see Open Risks;
> a candidate is in 9.4). The untrusted server can withhold a command and deliver it
> later, and the device will run it if its `command_seq` is above the mark. `command_seq` stops
> replay, not delay. Requiring `seq == mark + 1` was rejected because one lost command would wedge
> the device for good. The candidate fix is an `expires_at` inside the ciphertext, honoured only
> when the device has a trusted clock (`t` is 0 on a clockless one). That changes the command
> plaintext, so it wants a decision before the format is published.

### 11.4 Acknowledgement and pruning

- [x] `POST /devices/:id/commands/ack`, device-authenticated by the same Ed25519 key
      `POST /records` already verifies (`{ device_id, up_to: <cursor>, sig }`) — reusing check
      1's machinery rather than inventing a second way for the server to trust a device.
      Signing input is `device_id(16B) || up_to(8B BE)`, the same shape `buildAad`/`seqToBytes`
      already use for records, just without an AAD wrapper — there is nothing here that needs
      to look like `AAD || nonce || ciphertext`, since an ack has no ciphertext of its own
- [x] Server deletes commands at or below the acked cursor for that device, which is what the
      cursor from 11.2 is for: it lets the server prune without ever knowing what it pruned
- [x] An ack is safe to replay (advancing an already-advanced mark is a no-op), so it needs no
      compare-and-swap the way `last_seq` needs one on the write side
- [x] Test: an ack advances the cursor; a second identical ack changes nothing; a command posted
      after the acked point survives the prune

> Verified by hand with a throwaway probe (since deleted, same pattern as every other backend
> phase — `backend/` still has no test harness): 20 checks against a running server, standing in
> for the Phase 4.1 browser device derivation and the un-built dashboard/firmware halves of this
> phase. Two accounts, one device: queuing two commands returns strictly increasing cursors;
> polling returns both, oldest first, with ciphertext and nonce round-tripping byte-identical;
> the second account gets 404 queuing for the first account's device (matching every other
> cross-owner check in this codebase) and an unauthenticated queue gets 401; polling an unknown
> `device_id` returns an empty list rather than an error, so the poll route leaks no more than
> `GET /devices/:id/grants` already does; an ack signed by the wrong key is rejected (401); an
> ack up to the first cursor prunes exactly the first command and leaves the second; replaying
> that same ack prunes nothing (200, not an error); a second ack past the remaining cursor prunes
> it and leaves the queue empty; and acking against a made-up `device_id` is 404. A second probe
> confirmed the part the first one couldn't, since it acked everything before deleting: queuing a
> command and then deleting the device via `DELETE /devices/:device_id` removes the queued
> command too, by the same `ON DELETE CASCADE` the initial schema already uses for `records` and
> `grants` — migration `1785670000000_device-commands.js` adds the table and, per the same lesson
> `1785660000000_grants-device-b-index.js` already paid for, its `device_id` index up front.

### 11.5 Command types come from the schema, not a free-form channel

- [x] A device's schema (7.1) declares which command types it accepts and their argument shape
      — the same allowlist discipline 7.2 applies to rendering, now applied to what a dashboard
      is even allowed to *send*
      `schema.commands` in `lib/crypto/device-schema.js`: `{ type, label?, args: [{ name, type,
      min/max | max_bytes }] }`, identifiers `[a-z0-9_]` refused rather than cleaned, number
      arguments must carry both bounds. Additive to schema v1: an older client reading it drops
      `commands` like any unknown key. A switch field links to one with `command`, and only to
      the idempotent shape (one boolean named `value`, "set state to X"), which is how 11.0's
      steer towards idempotent commands is enforced rather than suggested. A bad command is
      dropped on read and its switch goes read-only; a field-only save keeps declared commands
      (`setDeviceSchema` defaults them to what is stored). The Fields form declares a switch's
      command by name (`withSetStateCommands`); there is no form for other command shapes yet,
      deliberately, since nothing on the dashboard can send them
- [x] `Toggle` widget (7.3) is the first client of this: wire it to 11.2's send path instead of
      leaving it read-only
      `ToggleWidget` in `DeviceDashboard.jsx` with `app/src/lib/send-command.js`: re-read the
      vault, check against the schema as it is now, reserve `command_seq` and write the vault,
      then derive, encrypt, post, zero. **The switch draws what the device reported, never
      what was asked for**; the line under it says what was asked and that it lands when the
      device next checks and reports back. Only offered once the device has reported a state
- [x] Bound argument size and type the way 10.2 bounds a notification message — a device that
      can be sent an arbitrarily large payload has a new resource-exhaustion surface it didn't
      have when it was only ever a writer
      `buildCommandArgs` refuses missing, extra, mistyped and out-of-bounds arguments before
      anything is reserved; text arguments are capped at 120 bytes (64 by default), 8 arguments
      a command, 16 commands a schema. The firmware already refuses a sealed command above its
      1100-byte buffer, and `encryptCommand` refuses a plaintext above the server's 1024. Wire
      format written up in `docs/protocol.md`, section 8, "Commands"

> 12 tests in `test/command-schema.test.js` (suite is 257), including that built arguments open
> under `decryptCommand` and that `__proto__` is an argument rather than a prototype write. **Not
> run against a server or a board**: no command has been sent from the screen yet. One edge is
> known and not handled: between a rotation's promote and its board write (8.4), the vault holds
> the new secret and the board the old, and a command sent in that window will not open on the
> board, which skips and acks it. Rotation's own screen is where that window is visible.

---

## Phase 12: Client Verification Extension

> **The number is not the order, and this is not on the product's critical path.** It depends
> on nothing past Phase 3 and blocks nothing. It is the one part of SIoT that could be research
> rather than engineering (design 10.6), so it is planned as a longer piece of work, not
> squeezed in. Numbered 12 rather than kept as 9.1 because it outgrew a sub-item.

The extension pins the client code a user approved and verifies every later version the browser
receives against it, showing a diff and waiting for approval. Design Section 10 is the
specification; this phase is the order to build it in.

### 12.0 The decisions this rests on

Read these before ticking anything below, the same way 10.0 and 11.0 have to be read first.

**The extension verifies what the browser receives, never what the server runs.** The server
cannot prove what it runs, and does not need to, because it holds no plaintext. Any hash the
server reports about itself is a claim and is never used. The extension hashes the bytes it was
served. Write-ups say "verifies the client code the browser receives", never "the server proves
its source code" (design 10.0).

**Without a reproducible build, the diff is theatre.** A diff of published source means nothing
unless building that source yields the exact bundle being served. Reproducibility comes before
any extension code.

**Pin a small core, not the whole app.** If every UI tweak raises a prompt, users learn to click
Approve. The key-handling code has to become a small, rarely changing core the UI cannot reach
into, so that what the user reviews is rare and short enough to read (design 10.3).

**The extension's own updates must not come from the party it checks.** A store that
auto-updates it, or a release pipeline shared with the SIoT server, is a bypass (design 10.2).

### 12.1 Related work first
- [ ] Read Meta's Code Verify write-up and its repository; note exactly how it works and what it trusts
- [ ] Survey binary transparency, browser-based E2EE trust, and E2EE / untrusted-cloud IoT designs
- [ ] Write down, in design 10.5, the precise differences from the closest systems, before building

### 12.2 Prerequisites in the client
- [ ] Reproducible client build: two clean builds of one commit on two machines are byte-identical
- [ ] Split a minimal trusted core (crypto, vault store, provisioning) from the UI, behind a real isolation boundary (design 15.8)
- [ ] Confirm the UI side never receives raw key material, only what the core hands it (same rule as 9.2)
- [ ] Release manifest listing the hash of every executed subresource, not just the entry HTML (design 10.1)

### 12.3 Extension core
- [ ] Minimal (~100 line) extension skeleton, vanilla JS, no build step
- [ ] On-install flow: force review, user approves, store the pinned hash locally
- [ ] On-update: fetch from GitHub, hash it locally, diff against the pinned version, require approval
- [ ] Never trust a server-supplied hash anywhere in the flow
- [ ] Cover official firmware library releases and widget plugins as well as the site (design 10)

### 12.4 Enforcement and distribution
- [ ] Investigate CSP + SRI so the browser enforces what the extension audits, given MV3 has no blocking `webRequest` (design 15.2)
- [ ] Decide distribution: self-hosted vs Web Store, and how no-auto-update survives it (design 15.3)
- [ ] Extension releases signed and hosted independently of the SIoT server's infrastructure

### 12.5 Transparency and delegated review
- [ ] Public append-only log of every released client version; extension rejects versions not in it (design 10.4, 15.9)
- [ ] Let a user delegate review to auditors they choose, without the decision leaving the user

### 12.6 Evaluation (the research half)
- [ ] Threat model: exactly what a malicious server can and cannot do with and without the extension
- [ ] Measure on real ESP32 hardware: pairing time, update overhead, memory
- [ ] Usability check of the approval flow: do people actually read the diff, and how often are they asked

---

## Phase 13: Mobile App

> **Deliberately vague, to be revisited.** Design 14.1 states the direction. Nothing here is
> designed yet, and these items are the questions to answer before there is a task list.

A mobile client that shows devices and readings, raises notifications on the phone, and sends
instructions to devices. It encrypts and decrypts on the phone, like the web client, and asks
nothing new of the server's trust.

**Instructions come from either client.** The web dashboard and the phone both send them over
Phase 11's command path. The web half is 11.5; the phone half is below.

**Notifications come from constantly polling the server.** The app fetches new records,
decrypts them locally and raises a local notification for alerts. This keeps 10.0 intact (the
server still cannot tell an alert from a reading) and involves no third-party push service.

- [ ] Choose the platforms and how the app is built, and decide how it reuses `frontend/lib/crypto/`
- [ ] Check what each OS allows for constant background polling, and its battery cost. Expect Android to need a visible ongoing service and iOS not to allow it; verify both before relying on either
- [ ] Decide what the phone may store. `kek` is memory-only today, and a background poll needs keys at rest. One candidate: only the `device_notify_key`s, in the platform keystore, so a stolen phone yields alerts and not reading history
- [ ] Decide how background polling authenticates. Records are fetched with a session that expires after 30 minutes idle and 12 hours at most
- [ ] Fetch everything since the last record seen, not just the newest page, so an alert cannot scroll out of view between polls (matters more with 9.4)
- [ ] Never present silence as "no alerts" (the 10.4 rule): a stopped poll, a withholding server and a quiet device look the same
- [ ] Send instructions to owned devices through Phase 11, limited to the command types the device's schema declares (11.5). Sending needs `device_command_key`, a live session and a vault write for `command_seq`, which is more than receiving alerts needs. Decide whether it requires unlocking the vault each time, so that a phone holding only notify keys cannot actuate anything
- [ ] Settle 11.3's command freshness decision first: a server can deliver a command late, and a phone user is likely to send one and walk away

---

## Open Risks: Ask Before Deciding

> **When work reaches one of these, stop and ask the project owner, and bring a proposal.** The
> owner's expectation is that these can probably be solved with more encryption. None is decided.

- [ ] Metadata that constant-rate uploads (9.4) do not hide: the timing of a person's own actions, source addresses, device count, reboots and offline periods, and the grant graph
- [ ] Withholding and deletion: heartbeats (9.4) would detect missing records, but nothing stops the server withholding them or recovers what it deleted
- [ ] Physical access to a board: `DEVICE_SECRET` is readable unless NVS encryption is on, which flash encryption alone does not provide. The firmware half is unbuilt (9.5, design 6.2, `docs/hardening.md`)
- [ ] A compromised device holding a grant: it reads everything the grant covers, and revoking means rotating and re-provisioning (design 9.3)
- [ ] Delayed commands (11.3), if the citation proposed in 9.4 is not adopted
- [ ] Hiding that an instruction was sent: padding (9.4) makes sizes match, but instructions use their own route, so this needs a constant stream towards the device from a client that stays running

---

## End-to-end walk, 2026-12-04

The real client and server were driven by a headless browser, with a stub standing in for Web
Serial and a script playing the devices using the secrets the stub was given. This supersedes
the "not walked in a browser" and "not run against a server" notes above for: sign-up, adding a
device (4.4), the device list and notifications with mark-as-read (10.3, 10.4), describing and
saving fields (7.1), the dashboard switch queueing a command the device key opens (11.5),
readings with a gap and a restart (6.3), CSV download (6.4), granting (8.1), granted reads (8.3),
rotation (8.4), unlock after reload, and delete (4.9). All passed. **Not covered:** anything on
hardware, JSON download, layout reordering, and the occupied-board and orphan paths. The script
was throwaway and is not in the repository.

---

## Suggested Starting Point

Work top-to-bottom through **Phase 0 → Phase 1 → Phase 2**. That gets you: a real backend/frontend skeleton, real client-side crypto, and a working signup/login flow with genuine zero-knowledge properties — testable end-to-end before any device or vault-content work begins.
