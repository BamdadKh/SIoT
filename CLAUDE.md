# SIoT

Zero-knowledge IoT platform. ESP32 devices encrypt readings client-side; the server is a
dumb, fully untrusted blob store.

## Read these first

- `SIoT_Design_Document.md`: the architecture. Section numbers are referenced throughout
  the code in comments; keep those references accurate if sections move.
- `ROADMAP.md`: an ordered task list. Work top-to-bottom, check items off as they land.

## How we work

We work deliberately and verifiably. Six rules:

1. **Follow `ROADMAP.md` in order, and stop at the first point where the work can actually
   be tested.** Not at the end of a phase, but at the next checkpoint that produces something
   observable: an endpoint that responds, a test that passes, a board that blinks. Then hand
   back with the exact commands to try it. Don't run three phases together because they're
   individually small.

2. **Tick roadmap items off as they land.** If the real implementation deviated from what the
   item assumed, tick it and append a short note saying what was decided instead. If an item
   was deliberately skipped, leave it unticked and add a `>` note explaining why. The roadmap
   is the record of what is actually done, so it is wrong for it to drift.

3. **Backend first.** The server is the substance of this project; the UI is downstream of it.
   Build the API, then build whatever is needed to exercise it. `frontend/` stays a plain-HTML
   test harness until Phase 2 needs real forms and routing.

4. **Throwaway scaffolding is encouraged.** Test consoles, seed scripts, debug endpoints, and
   hardcoded fixtures: write them freely to make the current step observable, and delete them
   when they stop earning their place. Mark them clearly (a comment saying what replaces it and
   when) so they don't get mistaken for real design. What is *not* acceptable is throwaway
   work on a security boundary: no "temporary" plaintext paths, skipped signature checks, or
   dev-only auth bypasses. Convenience never gets to weaken the crypto.

5. **New UI work matches the existing screens, not just the design tokens.** Layout rhythm,
   spacing, copy tone, and how a screen states its state (see the plate-chrome and visual
   language notes below) all carry over from screen to screen. Look at a neighboring screen
   before building a new one. When judgment calls come up, the `frontend-design` skill and the
   `claude-design` MCP tools are available; use them rather than guessing at a one-off style.

6. **New UI is Opus-only.** Sonnet writes backend code, tests, docs, and everything else freely,
   including minor UI edits: copy changes, spacing fixes, wiring an existing component to a new
   endpoint. Building a new screen or component is reserved for Opus. A Sonnet session that hits
   that boundary should say so and stop rather than build it anyway.

When something in the roadmap turns out to be wrong or premature, say so and propose the change
rather than silently working around it.

## The one rule

Every change is evaluated against a single question:
**does this give the server plaintext access to anything, even indirectly?**

If the answer is yes, the change is wrong regardless of how convenient it is. The server may
only ever see: usernames, client salts, `DEVICE_ID`, `device_sign_pub`, sequence numbers,
nonces, opaque ciphertext, and timing metadata. Nothing else.

Corollaries that are easy to violate by accident:

- Never add a server-side endpoint that decrypts, transforms, or validates payload *contents*.
  The server's only record checks are the three in Section 7.4 (signature, `seq` monotonicity,
  nonce well-formedness), and none require decryption.
- Never log a request body containing key material or ciphertext at a level that ships to disk.
- `login_key` is password-equivalent. It is hashed with Argon2id server-side before storage,
  never stored raw.
- Randomness is always `crypto.getRandomValues` / `crypto.randomBytes`. Never `Math.random`.

## Layout

```
backend/       Fastify + TypeScript API (the main focus of development)
frontend/      One npm package, two clients:
  app/           the real React + Vite client (Phase 0.4 onwards)
  index.html     plain-HTML test console, still here, still useful
  lib/crypto/    client crypto, shared by both and by `node --test`
firmware/      SIoT/          the device library (Phase 5), Arduino, ESP32 only
               esp32-provisioning/  the serial listener the browser writes credentials with
               esp32/         the dead unencrypted spike, kept for reference only
docs/          protocol.md    the published wire contract for third-party clients
               vectors/       known-answer vectors, generated and re-checked by the suite
extension/     Client-verification browser extension (Phase 12, not started)
```

## Running it

```bash
docker compose up -d            # Postgres :5433, Redis :6379
cd backend
cp .env.example .env            # first time only
npm run gen-cert                # first time only, self-signed dev TLS cert
npm run migrate:up              # apply migrations
npm run dev                     # https://localhost:3030
npm test                        # node --test against a disposable siot_test database
```

`npm test` in `backend/` creates `siot_test` on the compose Postgres if it is missing,
migrates it with the real migrations, wipes it and Redis database 15, then drives
`buildApp()` through Fastify's `inject` (`test/helpers.ts`). It never reads `.env`, and
`scripts/test-db.js` refuses to wipe a database whose name does not end in `_test` or Redis
database 0. TLS stays on: `inject` opens no socket, so there is no plaintext mode to add.
Client-derived values are random bytes of the right length, because the server cannot tell
the difference; devices get real Ed25519 keys and records are signed from the layout in
`docs/protocol.md`, not from `src/lib/seq.ts`, so a bug there fails a test rather than
matching one. Tests never import `frontend/lib/crypto/`.

The frontend is one package holding the React client, the test console, and the crypto:

```bash
cd frontend
npm install                     # first time only
npm test                        # node --test over lib/crypto/
npm run dev                     # https://localhost:5173, the real client
```

The Vite dev server runs HTTPS off the backend's own certificate and proxies the API
paths to `:3030`. Both of those are load-bearing, not convenience: the session cookie is
`Secure; SameSite=Strict`, so a plaintext dev server drops it silently and every
authenticated request 401s with nothing to show why. `npm run gen-cert` in `backend/`
has to have run first. Adding a server route means adding it to `API_PATHS` in
`vite.config.js` too; a missing entry shows up as `index.html` arriving where JSON
was expected.

Then open <https://localhost:3030/> for the test console, which polls `GET /health`.
The browser will warn once about the self-signed certificate. That is expected, so accept it.
Do not "fix" it by turning TLS off.

`npm run typecheck` before considering anything done.

The cert's SANs cover `localhost` plus every LAN address of this machine, so a device on
the same network can reach the dev server by IP and still validate. `npm run gen-cert`
also prints the SPKI pin, which is what Phase 5.6 firmware will pin.

## Decisions already made (don't relitigate)

- **No npm workspaces.** `backend/` is a standalone package, `frontend/` is another. The
  React client did land, and it did not need workspaces: `vite.config.js` sits at
  `frontend/` with `root: 'app'`, so one `package.json` covers the app, the test console
  and the crypto tests.
- **The test console stays.** It is not superseded by `frontend/app/`. It exercises
  `lib/crypto/` directly with no React in the way, which is what you want when the
  question is whether a derivation is correct rather than whether a screen renders.
- **Hand-rolled router, ~40 lines** (`app/src/lib/router.jsx`), not React Router. There
  are four screens and no nested routes, params, or loaders to justify the dependency.
- **Fonts are self-hosted** via `@fontsource`, never Google Fonts. A zero-knowledge
  product that phones a third party on every page load is telling on its users for the
  sake of a stylesheet.
- **A control sits in the text flow, and prose never trails after one.** The reference shape
  is `SignIn`'s footer: a `.small` line whose *last* element is the control ("No account yet?
  Create one"). A button wedged mid-sentence with text continuing after it reads as broken.
  `.button-link` is `display: inline` for this reason: it inherits `display: flex` from
  `.button`, which is invisible inside the `.row` footers (a flex item is blockified anyway)
  and obviously wrong the moment one sits in a sentence.
- **There is one link appearance, and it is the bare `a` rule.** Olive, 600, no underline
  until hover, whether the element is a `<Link>` or a `<button className="button
  button-link">`. An earlier pass had a second variant (`.button-link-quiet`: plain weight,
  underlined at rest) for links sitting under a primary button, on the reasoning that two
  olive controls in a column argue about which is the thing to press. Reverted: what it
  actually produced was two link weights and two underline behaviours in one app, and
  "Add it without one" reading as a different kind of thing from "Create one" three screens
  away. If a link under a button ever competes with it again, the answer is fewer controls
  on that screen, not a second link style.
- **A disabled link-control is faint ink, never a filled shape.** `.button:disabled` paints
  `--control-off` at specificity 0,2,0 and beats `.button`'s own `background` declaration, so
  a `.button-link` that is merely `display: inline` inherits a filled block the moment it is
  disabled. A disabled `.button` is neutral, not a paler olive: a faded olive block still
  reads as the thing to press, and forms that start disabled made it the loudest thing on
  screen. `.button-link:disabled` exists to undo that and has to keep winning on source
  order; it is not decoration.
- **The device page is two columns, data left and actions right.** `DeviceDetail` puts
  Dashboard, Readings, Fields and Download in `.device-main` and Name, Grants, Credentials
  and Delete in `.device-aside`, under a ruled `.spec` strip. Each `section.device-section`
  is a ruled panel (the plate's surface, never its ticks). It was one 560px column of nine
  equal sections pinned left in a page twice that wide, and the readings scrolled away
  under the forms. The columns fold to one below 860px.
- **Labels are sentence-case sans, and nothing is set below 12px.** Field labels and spec
  keys were 9px mono capitals and identifiers 10px mono; the one value a device page exists
  to let someone copy was the hardest thing on it to read. Mono stays for values the
  machine owns, at `--size-mono`, and shrinks to the surrounding size inside a sentence.
- **Status panels are one family: `.alarm`, `.success`, `.board-note`.** Same box metrics,
  differing only in token. `.board-note` is the neutral member, for things that are neither
  failures nor completions ("this board is blank", "added but not written to hardware"). It
  takes the ground and rule of the input field, not `--paper` and `--line-strong`: a darker
  block outlined in its own container's border colour reads as a hole cut in the plate.
- **Design tokens are the whole palette** (`app/src/styles/tokens.css`); screens never
  hardcode a colour. The two accents are not interchangeable: `--olive` is every action the
  user can take, `--rust` is the mark (the wordmark and the registration ticks) plus work
  being waited on or a vault that cannot be opened. A control that comes out rust is a bug,
  and so is a wordmark that comes out olive.
- **The plate chrome never carries state.** The four registration ticks and the wordmark look
  identical on every screen; locked, busy and error are said by the heading and the control,
  where someone is already looking. Markers that change to signal state were explored and
  rejected. A stray `.seal` square survived that rejection on the unlock screen and has been
  removed; anything like it reappearing is the same mistake.
- **Account actions live under the username, not beside it.** The top bar has exactly one
  control, and it is the username: olive with a caret, because olive is the token that says
  "you can press this" and mono is the face that says "this is the name the server stores".
  Change password and sign out are items in a disclosure under it (`AccountMenu.jsx`), not
  loose buttons in the bar, so a rare action and a session-destroying one are not sitting
  where a stray click lands. Hover opens it, but hover is never the only way in: it is a real
  disclosure button, so click, Tab and Escape all work, and it is deliberately not
  `role="menu"` (that pattern owes the reader roving tabindex for what is two controls in a
  box). `.button-quiet`, the pill those two buttons used to wear, was deleted rather than left
  in `base.css` for a later screen to copy because it was there.
- **Directory names are `backend/` and `frontend/`**, not the `server/`/`client/` the roadmap
  suggests. The dirs predate the roadmap, and renaming buys nothing.
- **`pg` directly, no ORM.** Raw SQL in `backend/src/`, with a thin `Postgres` wrapper
  (`query`, `queryOne`, `transaction`) in `src/db/postgres.ts`.
- **TypeBox, not zod**, for request/response schemas. It compiles to the JSON Schema Fastify
  validates with natively, so there's no double validation pass.
- **CommonJS**, `module: node16`. Imports still carry `.js` extensions so an ESM move is cheap.
- **`seq` is `numeric(20,0)`, not `bigint`.** It is a uint64 (`(boot_epoch << 32) | msg_counter`)
  and overflows a signed bigint. `pg` returns it as a string, so parse to `BigInt`, never `Number`.
- **`vault_version` lives on `users` only**, not duplicated onto `vault_blobs`, so the two
  cannot drift. v1 vault granularity is one blob per user.
- **The vault version is bound into the blob twice**, in the AAD *and* in the plaintext
  envelope (`frontend/lib/crypto/vault.js`). The AAD copy means a blob served under a version
  it was not written at will not open; the plaintext copy means a disagreement between the two
  is a named error instead of a bare `OperationError`. Neither catches a *consistent* rollback
  (an old blob, honestly labelled), which is what the client's cached high-water mark is for.
- **`PUT /vault` conflicts are a single-statement compare-and-swap**, not a read-then-write.
  Two tabs saving at once must not both pass; a `select` followed by an `update` lets them.
- **One supported hardware path: ESP32, credentials written to NVS over Web Serial** (design
  5.3). Chromium-only and ESP32-only is a deliberate narrowing, not a gap to fill. Copy-paste
  was tried as the default and reverted: it costs the three properties the guided flow exists
  to provide: no clipboard exposure, no secret in source control, and the overwrite check in
  5.4, which cannot exist without a channel to the board. Other hardware is served by a
  published protocol (`docs/protocol.md`, Phase 4.7) plus a reveal button, not by a second
  guided flow.
- **Credentials live in their own `siot` NVS partition, and its offset is load-bearing.**
  `firmware/esp32-provisioning/partitions.csv` is the stock 4MB `default` table with one
  partition inserted. A namespace in the stock `nvs` was rejected: the application owns that
  partition, `nvs_flash_erase()` and a misaimed `Preferences.clear()` wipe all of it, and a
  factory-reset routine is an ordinary thing for a sketch to have. Moving `siot` in a later
  revision orphans every board already provisioned, since the bytes stay at the old address
  and the new table looks past them. Append or grow spiffs' end; never shift it.
- **The provisioning wire carries `DEVICE_SECRET` in one direction only.** There is no command
  that reads it back, and adding one would turn every provisioned board into a secret
  extractor for anyone who can reach the port. `WRITE` verifies itself by reading both values
  back and comparing in RAM, reporting only whether they matched.
- **`WRITE` is a compare-and-swap**, carrying the id the tool believes is on the board. Design
  5.4 keeps the overwrite *decision* in the tool, which is right (only the tool has the vault
  and can tell "your greenhouse sensor" from "not yours"). The swap is what makes it binding:
  a board can be unplugged and another plugged in between the read and the write. Same shape
  as the `vault_version` and `last_seq` swaps on the server.
- **The serial transport uses one long-lived pump, never a read raced against a timeout.**
  Racing `reader.read()` per exchange leaves the read outstanding when the timeout wins, and
  it then eats the next chunk off the wire. That turns the handshake retry loop, which exists
  to wait out the DTR/RTS auto-reset boot chatter, into a way to lose the board's answer.
- **"Add it without one" is the non-ESP32 path, not just the no-board-to-hand path.** The
  guided flow is deliberately one hardware target; everything else is served by the published
  protocol plus a reveal. Copy that names only "no board to hand" tells every non-ESP32 user
  the product is not for them.
- **"Reveal credentials" is an escape hatch and must not be shaped like a path.** Reached by a
  deliberate action on an existing device, never offered during setup; reveals on demand and
  does not stay revealed; states its costs at the moment of revealing. Past that button the
  guarantees in the design document genuinely stop, and a flow that made it look routine would
  be misrepresenting where the boundary is.
- **The occupied-board override is the same species, and takes the same shape.** Design 5.4's
  refusal is the default state and offers no submit at all; the override is a second deliberate
  click on a link, and it does not stay armed, because reconnecting is a different board and so
  a fresh decision. It exists because an unconditional refusal makes a board carrying a dead
  device permanently unusable and no vault entry can release it. What it overrides is the tool's
  willingness to offer the write. The board's compare-and-swap is untouched and must stay that
  way: it is what stops a board swapped between the read and the write being provisioned against
  a check computed for a different one, and no UI state may weaken it.
- **Device names live in the vault, encrypted.** There is no `name` column on `devices` and
  adding one is the kind of change the one rule exists to catch: "bedroom motion sensor"
  beside the upload timestamps the server already holds is a labelled occupancy log. Renaming
  is an ordinary vault write. A locked vault can show `DEVICE_ID`s and liveness but no names,
  which is the honest rendering of what the client actually knows.
- **Deleting a device is two deletes, and the server row goes first.** `DELETE /devices/:id`
  and the vault `PUT` cannot be one transaction, so the order is chosen by which half-finished
  state a person can be left holding, the same way 4.4 chose the provisioning write order.
  Server first, and a failed vault write leaves an `UNREGISTERED` device: a state the list
  already renders, costing nothing to retry. Vault first, and a failed server delete leaves an
  `ORPHAN`: unreadable records, unreclaimable storage, and a `DEVICE_ID` that can never be
  registered again because the row still holds the primary key. One order is recoverable; the
  other manufactures the exact state deletion exists to escape. The delete is hard, with no
  tombstone: a tombstone is a retained record of a device someone asked to erase, and it would
  hold the id occupied forever. `records` and `grants` go by `ON DELETE CASCADE`, and grants
  cascade on *both* columns by design, not by oversight.
- **Liveness is derived from signed records, and is a lower bound.** The server cannot forge a
  newer record at a higher `seq` (it lacks the signature), so it cannot make a dead device look
  alive; it can withhold and make a live one look dead. Every freshness signal here fails in
  that direction. So the UI shows *when a device was last heard from*, never asserts "offline"
  as a fact about the device, since a withholding server and a flat battery are indistinguishable
  from the client.
- **Plate screens share one head and one foot, and the vertical rhythm is three gap steps.**
  `PlateHead` (wordmark, heading, optional lede), `PlateFoot`/`SessionFooter` (the rule and
  what is under it), and `.stack` with `stack-3/4/5`. Before this, five plates each set their
  own margins and the numbers disagreed by a step in three places: invisible on any one screen
  and obvious the moment two are opened one after the other. New screens use these rather than
  writing `style={{ marginTop: ... }}`, which is what drifted. Paragraph spacing inside the
  `.alarm`/`.success`/`.board-note`/`.unreadable` family is in the stylesheet for the same
  reason.
- **Revealing credentials is one deliberate click, states its costs above the values, and does
  not stay revealed.** Component state only, so leaving the page or backgrounding the tab hides
  it; deliberately *not* a countdown, because a timer that yanks the value away mid-transcription
  is a UI people work around by screenshotting, which is a worse resting place than the screen.
  The costs sit above the values, not below: a warning under the thing it warns about is a
  warning read after the decision it was for.
- **`docs/protocol.md` is the contract, and its vectors are generated by the shipped code.**
  `frontend/scripts/generate-vectors.js` imports `lib/crypto/` through the path the browser
  uses, and `test/protocol-vectors.test.js` re-derives every field on every `npm test`. A
  vector file written beside an implementation agrees with that implementation's bugs; this
  one cannot drift from the code, and the document quoting it cannot drift from either.
- **The CBOR profile is deliberately small and hand-rolled** (`lib/crypto/cbor.js`): no byte
  strings, no tags, no indefinite lengths, no duplicate or non-text map keys. The decoder runs
  on a blob a device wrote, and a device is a program somebody else wrote. Encoding is
  deterministic so the vectors reproduce; a *device* need not sort its keys, since nothing
  verifies the encoding and the signature covers whatever bytes it actually produced.
- **`boot_epoch` lives in the `siot` NVS partition, not the application's `nvs`.** Losing it is
  not an inconvenience: the device restarts at epoch 1, repeats a `seq`, and reuses a nonce.
  A `Preferences.clear()` or an `nvs_flash_erase()` in a factory-reset routine reaches the app
  partition, which would make that routine rather than unlikely. `begin()` writes it and reads
  it back before returning any record, and refuses to produce records at all if it cannot:
  no telemetry beats nonce reuse. `SIOT ERASE` leaves it behind on purpose, because a counter
  is not a secret.
- **The device library compiles against nothing outside the ESP32 core.** mbedTLS for HKDF and
  hardware AES-256-GCM, libsodium for Ed25519 (mbedTLS has none, in any version), TinyCBOR for
  the payload; all three are already on the core's include and link lines. Same reasoning as
  `backend/src/lib/ed25519.ts` using Node's own: the platform ships an audited implementation.
- **Firmware retries re-send the same bytes, never a rebuilt record.** An identical record at
  an identical `seq` is the same record; a fresh plaintext at that `seq` is nonce reuse. So
  `buildRecord` happens once, outside the retry loop, and `msg_counter` advances per record
  rather than per attempt. Only network and 5xx failures are retried: a 400 or a 401 will be
  refused identically forever, and a 404 latches, because a deleted device that retries is a
  board flattening its battery against a server that will never accept it.
- **The device pins the server's certificate, not its SPKI**, which deviates from roadmap 5.6.
  `WiFiClientSecure` exposes no hook for a public-key hash. Pinning the certificate is strictly
  narrower, so it errs towards refusing; rotation for pinned devices is design 15.1 either way.
- **The backend serves `frontend/` statically in dev** (`SERVE_TEST_FRONTEND=true`). This is
  purely so the test console is same-origin: no CORS, and session cookies work unmodified.
  Delete it when the real client exists.
- **TLS is on in dev too**, via a self-signed cert generated by `scripts/gen-dev-cert.js`
  (the `selfsigned` package, not `openssl`, which isn't reliably on PATH on Windows).
  `TLS_ENABLED=false` exists as a debugging escape hatch and logs a loud warning; it is not
  a supported mode. There is no plaintext listener and no HTTP→HTTPS redirect.
- **Client crypto lives in `frontend/lib/crypto/`, never in `backend/`.** Physical separation
  is weaker than a cryptographic guarantee, but it means "just derive the kek server-side"
  cannot be written without an obviously wrong import path. It stays *outside* `app/` too,
  reached by the single `@siot/crypto` alias in `vite.config.js` rather than copied in, so
  the modules `node --test` covers are byte-identical to the ones the browser loads.
  There is no bundler-only second copy that could drift.
- **Tests are `node --test`, no framework.** Node's Web Crypto is the same API the browser
  exposes, so the tests run the exact ESM modules the client loads: no jsdom, no mocks, no
  transpile. Same reason the browser gets an import map for `hash-wasm` instead of a bundle:
  one copy of the code, tested and shipped.
- **Fastify's Ajv runs with `removeAdditional: false`.** Its default silently strips
  properties an `additionalProperties: false` schema doesn't name, which would turn a client
  that accidentally posts `kek` into a 201. Unknown fields are a 400.
- **`@node-rs/argon2` for the server-side hash of `login_key`**, at m=19 MiB/t=2/p=1, lighter
  than the client's m=64 MiB on purpose (see `src/lib/login-key.ts` for why that isn't a
  weakening). Never import it into anything that touches `kek`. Its 2.0.2 `verify` decodes the
  password as UTF-8 even though `hash` takes bytes, so both go through `argon2Input()`, which
  base64s the key first. Hashing one encoding and verifying another rejects every correct
  password, so that helper is not optional on either path.
- **Login throttling is a hand-rolled Redis counter**, not `@fastify/rate-limit`. A request
  budget is the wrong shape: the ladder must advance only on a *wrong* answer, survive a
  restart, and key on account and source address independently. See `src/lib/rate-limit.ts`.
- **Unknown usernames still pay for an Argon2 verify**, against a decoy hash of random bytes.
  A fast 401 for "no such account" and a slow one for "wrong password" is a cleaner account
  oracle than anything `GET /salt` defends against.
- **Authenticated routes are protected by their Fastify scope, not by an allowlist.** `app.ts`
  registers them inside a plugin that owns the `requireSession` hook; put a new route there
  and it is protected, put it outside and it is public. The mistake this shape makes easy is
  an unexpected 401, not an open endpoint. Phase 6's `POST /records` authenticates by device
  signature instead and needs its own scope.
- **HSTS is set in production only.** The header is host-scoped and ignores the port, so
  emitting it on `localhost` would force HTTPS on every other project served from localhost
  on this machine, for a year, with no convenient undo.

## Conventions

- Conventional commits: `feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`.
- Never add a Claude/AI co-author trailer to commits.
- Binary values (keys, salts, ciphertext, `DEVICE_ID`) are `bytea` in Postgres and base64url
  on the wire. Do not mix in hex.
- Comments explain *why*, especially where the reason is a security property. A comment that
  restates the code is noise; one that says "this is what makes nonce reuse structurally
  impossible" is the point.
- No em dashes, anywhere: not in code comments, commit messages, roadmap notes, or this file.
  Rephrase with a period, a colon, a semicolon, or parentheses instead of reaching for one.

## Current state

**Phases 0, 1, 2 and the server half of 3 complete.** Server boots over HTTPS,
connects to Postgres and Redis, health check reports both and 503s when either is down, schema
is migrated. The full client key hierarchy of Section 2.1 exists in `frontend/lib/crypto/`:
Argon2id → master_key → HKDF → `login_key`/`kek`, plus `vault_key` generation and AES-256-GCM
wrapping, with 28 passing unit tests and a panel in the test console that runs the same
modules in a real browser.

`POST /signup` works end-to-end: the test console derives everything locally and posts only
`{ username, salt, login_key, wrapped_vault_key }`; the server Argon2id-hashes `login_key` and
writes the row. `GET /salt` returns the stored salt for real accounts and an HMAC decoy for
unknown ones, structurally and timing-wise identical.

`POST /login` completes the loop: throttle check, Argon2id verify (against a decoy hash when
the account does not exist), then a session in Redis under `sess:<sha256(id)>` with a 30 min
idle TTL and a 12 h absolute cap, delivered as `HttpOnly; Secure; SameSite=Strict`. The session
lifecycle is closed: `requireSession` resolves the cookie and slides the idle window,
`GET /session` says who you are, and `POST /logout` / `POST /logout-everywhere` revoke one or
all. `GET /vault-key` returns the sealed 60-byte blob, which the client opens with the `kek` it
still holds from login, the first response the server hands back that it cannot read itself.

`PUT /vault` and `GET /vault` close Phase 3.1 and the server half of 3.2. The client seals the
whole vault document under `vault_key` with the version bound into both the AAD and the
plaintext envelope; the server compare-and-swaps `vault_version` in one statement, so a write
that does not follow the current version is a 409 and two simultaneous saves cannot both land.
A never-written vault reads as `{ vault_version: 0, ciphertext: null }` rather than a 404, so
the client's rollback check has no branch that skips it. Routes are `/health`, `/signup`,
`/salt`, `/login`, `/session`, `/logout`, `/logout-everywhere`, `/vault-key`, `/vault`.

**Accounts created before the `argon2Input()` fix cannot log in.** Their `login_key_hash` was
computed over raw bytes rather than the base64 form. Dev data only; sign up again.

**Phase 0.4 is now done too, out of order.** `frontend/app/` is a real React + Vite client
with four screens (sign in, sign up, unlock, devices) talking to the seven endpoints
above. Which screen shows is decided by two independent facts rather than one: is there a
session (the cookie, survives a reload) and is the vault open (`kek` in memory, does not).
The pair (session, locked) is where every refresh lands, so `Unlock` is a real screen, not
a redirect. It never calls `/login`: the password is checked by whether the derived `kek`
opens the 60-byte blob, entirely client-side, and a wrong guess is a GCM failure the
server is never told about. The React client does **not** read or write the vault document
yet; that is the rest of Phase 3.2, and it needs the IndexedDB high-water mark and a
rollback warning someone can act on. Until then the vault round-trip lives in the test console.

The visual language is surveyor's field paper: warm ruled ground, one plate shape with
registration ticks at its corners, Archivo for everything with Martian Mono held back for
values the machine owns rather than the person. Argon2id's ~1s gets an honest label and an
indeterminate bar, never a spinner or a fake percentage, since the wait is the security
property working.

`backend/` had no test harness through every phase below; each was verified by hand against
a running server, and the "no automated test" notes in them are history. It has one now
(see "Running it"): 25 cases covering `/salt` indistinguishability, the three record checks
and their races, device registration and the cascading delete, the vault compare-and-swap,
grant ownership, and the command queue's signed ack. Nothing covers the React screens.

`firmware/esp32/esp32.ino` is the old unencrypted spike and **no longer works against this
server**. Its `POST /button` endpoint is gone and the server is HTTPS-only. That is intended;
it gets replaced wholesale by the SIoT library in Phase 5.

**Phase 3.1 and 3.2 are both done now**, server and client halves. `PUT /vault` / `GET /vault`
close the write path and the version-based conflict guard as before, and the client-side
rollback defence described in the design document (Section 8) is now real: `Devices.jsx` fetches
the vault on mount, compares its version against a high-water mark cached in IndexedDB
(`frontend/app/src/lib/vault-version-store.js`, keyed **by username** so switching accounts on
one browser is not mistaken for a rollback of the account it replaced; the first version of
this was keyed globally per origin, and that mistake was caught by hand-testing an account
switch rather than by design), and refuses to trust anything the AAD/envelope checks in
`vault.js` would have let through: a blob that is old but honestly labelled with its own old
version. A caught rollback renders a rust-styled panel (rust, not the generic alarm colour,
since this is "a vault the client will not open", the case tokens.css already reserves rust for)
naming both versions and telling the person not to make vault changes until it is resolved.
Verified by hand against a running server: wrote the vault to v2, rolled `users.vault_version`
back to 1 directly in Postgres, reloaded, and got the warning; restored to the true v2, and the
warning cleared on the next reload. No automated test; `backend/` still has no test harness.

**Phase 3.3 is done**, closing Phase 3. `ChangePassword.jsx`, reached from the account menu on
`Devices`, derives a new `master_key`/`kek` from the new password and re-wraps the existing
`vault_key` from the keyring under it; vault contents never move. The screen itself is a `Plate`,
matching Sign in and Create account, with "Devices" and "Sign out" as footer links the way
`Unlock` already does, not the `TopBar` shell `Devices` uses; a first pass borrowed `TopBar`
instead and read as off-centre and inconsistent once it was actually looked at next to its
neighbours, exactly the mistake rule 5 above exists to catch. `POST /change-password` lands the new
salt/hash/wrapped key in one statement, but only after checking a `current_login_key` the body
also carries against the stored hash, the same Argon2id verify `/login` uses. That check is not
in the roadmap item as written, and it earns its place: without it, a stolen session cookie alone
(no `kek`, no XSS) could overwrite `wrapped_vault_key` with anything at all and permanently orphan
the real `vault_key`, since the server has no plaintext to check a new wrapped blob against.
Wrong current password is a 403, throttled by its own Redis bucket keyed by user id
(`changePasswordThrottle`) rather than sharing `/login`'s username-keyed one, since reaching this
endpoint at all already requires a live session, a materially higher bar than `/login`'s "know a
username". Verified by hand: old password stops working at `/sign-in`, new password logs in and
unlocks the same vault with no rollback warning.

The client-visible route for this screen is `/password`, not `/change-password`, and that
difference is load-bearing rather than cosmetic. The server route is `POST /change-password`;
giving the client screen the identical path meant a full page reload there got proxied straight
to the backend (`GET`, 404) instead of falling through to the SPA shell, the same collision
`/sign-in` vs `/login` and `/sign-up` vs `/signup` already exist to avoid. Adding a route that is
both a server endpoint and something the client needs to reload on needs two names, the way every
other authenticated action already has one name for the API and another for the screen.

`backend/` still has no test harness; this phase adds to that gap rather than closing it.

**Phase 4 has a backend-only slice done: 4.2 and the server half of 4.8.** `POST
/devices/register` (`src/routes/devices.ts`) takes `{ device_id, sign_pub }` from an
authenticated session and inserts into `devices`; uniqueness comes from `device_id` being the
primary key, not a pre-`SELECT`, so a conflict is a 409 and it is checked globally across
owners, not per-account. `GET /devices` returns `device_id`, `last_seq`, and `last_seen_at`
(a new nullable column, migration `1785626993678_devices-last-seen.js`, chosen over
`max(created_at)` over `records` for the same reason `last_seq` already lives on `devices`
rather than being computed from it) scoped to the caller's own devices, `cache-control:
no-store`. Nothing populates `last_seen_at` yet; that lands with Phase 6's `POST /records`
insert, so every device currently reads back `null`, which is correct until then. 4.1, 4.3,
and the rest of 4.8 (browser-side key derivation, the vault device record, and the client join
that produces names and liveness) are `frontend/` work and were deliberately left for a
session that touches the frontend. Verified by hand with a throwaway script generating random
`device_id`/`sign_pub` bytes directly, standing in for 4.1's derivation: registration,
duplicate rejection, cross-owner uniqueness, unauthenticated 401, malformed-length 400, and
per-owner scoping on the list route all behaved as expected. No automated test; same gap as
the rest of `backend/`.

**Phase 6.1 and 6.2 are done, out of order and backend-only, same as 4.2/4.8 before them.**
`POST /records` (`src/routes/records.ts`) is the first route authenticated by a device
signature rather than a session cookie, so it is registered in its own public scope in
`app.ts`, not inside `requireSession`'s. It runs design 7.4's three checks in order:
`Ed25519_verify` against the registered `sign_pub` (`src/lib/ed25519.ts`, Node's native
`crypto.verify` via a JWK-reconstructed key, no dependency needed), `seq > last_seq` as a
single-statement compare-and-swap in the same transaction as the insert (same shape as the
`vault_version` CAS), and the nonce/`seq` consistency check. `GET /devices/:id/records`
(`src/routes/devices.ts`) closes 6.2, cursor-paginated by `seq` rather than time since `seq`
is the authoritative order and a device's clock is never trusted for anything else either.

Design 7.3's AAD needs `version` and `record_type` bytes that section 7.3's own `POST
/records` example body does not carry. Resolved by treating both as fixed v1 protocol
constants (`PROTOCOL_VERSION`, `RECORD_TYPE_V1` in `src/lib/wire-format.ts`) rather than wire
fields; see the roadmap 6.1 note for the reasoning, and `docs/protocol.md` (roadmap 4.7, not
yet written) needs to state it as a non-negotiable for third-party firmware.

6.3 (client-side decrypt and gap detection) is `frontend/` work and was left for a session
that touches the frontend, same reasoning as 4.1/4.3/4.8's remainder. Verified by hand with a
throwaway script standing in for the Phase 5 firmware and Phase 4.1 browser derivation
(neither exists yet): a correctly signed upload, a replayed `seq`, a tampered signature, a
mismatched nonce/`seq` pairing, an unknown `device_id`, a `boot_epoch` jump exercising the
full uint64 range, and paginated reads scoped correctly per owner. No automated test; same
gap as the rest of `backend/`.

Phase 7 (dashboard/schemas) has no backend slice at all — a schema is just vault contents,
already served by `PUT`/`GET /vault` — so it was skipped whole rather than partially.

**Phase 8.2 (grant storage) is done, backend-only.** `src/routes/grants.ts` and migration
`1785650000000_grants.js` add the `grants` table and two routes: `POST /grants`, session
authenticated, requiring the caller to own *both* named devices (checked in one query, so
there is no window between checking each side); and `GET /devices/:id/grants`, public and
registered alongside `POST /records`, since Device A's own firmware polls it (design 9.3) and
holds no session the same way an uploading device does not. The roadmap item as written flags
its own open policy question ("must own both devices or have rights — decide policy"); this
pass decided "must own both", since nothing else in the design or roadmap has a cross-user
device-sharing primitive for "have rights" to mean anything yet. The `grants` table has
deliberately no uniqueness constraint on `(device_a_id, device_b_id)`: design 9.3's "old data
stays readable by A forever" depends on A being able to fetch the grant wrapping the *old*
`device_B_data_key` after B's `DEVICE_SECRET` rotates, and upserting on re-grant would destroy
that row. 8.1 (grant creation UI), 8.3 (device-side grant consumption), and 8.4
(re-provisioning UI) are `frontend/app/` and Phase 5 firmware work, left for sessions that
touch those. Verified by hand: two accounts, three devices; granting between one account's own
two devices succeeds, naming the other account's device on either side is rejected (403), an
unauthenticated create is rejected (401), a second grant for the same device pair adds a row
rather than replacing one, and an ungranted device reads back an empty list. No automated
test.

**Phase 4.1 and 4.3 are done, `frontend/lib/` only, no screens touched.** `lib/crypto/device.js`
mints a `DEVICE_ID`/`DEVICE_SECRET` pair and splits the secret under the two HKDF labels design
5.1 names, and `lib/crypto/ed25519.js` turns the signing seed into the `sign_pub`
`POST /devices/register` wants. Web Crypto has no seeded `generateKey`, so the seed goes in
through the fixed 16-byte PKCS#8 preamble every Ed25519 private key shares and the public half
comes back out through a JWK export, which is the only route Web Crypto offers from a private
key to its public bytes. That is also why the imported key is `extractable: true`: it is the
mechanism, not laxness. No `@noble/ed25519` or `tweetnacl`, for the same reason
`src/lib/ed25519.ts` has none. `deriveDeviceKeys` hands back the data key and the public key
and zeroes the signing seed; `ed25519Sign` exists for tests and firmware stand-ins, and an
`app/` screen importing it would be the bug.

`lib/crypto/vault-document.js` is the shape of what the sealed blob contains: a device list
where each entry is `{ id, secret, name, added_at }`. It does **not** encrypt `DEVICE_SECRET` a
second time the way roadmap 4.3 reads; the document is already sealed under `vault_key`, and a
nested layer under the identical key buys a nonce to manage and no confidentiality. Every
function returns a new document rather than mutating one, because a `PUT /vault` 409 means
refetching and re-applying and an in-place edit would have corrupted the copy being retried
from. Reading drops entries it cannot parse (with a count, not silently) rather than throwing,
since the blob is authenticated and one bad record must not hide the rest. Names are stripped
of controls, bidi overrides and zero-width characters: a display-integrity measure, not an XSS
one.

**Phase 4.3 is closed and 4.8's client half with it; 4.4 has a screen that stops short of the
board.** `app/src/lib/vault-store.js` is the only way the React client touches the vault:
`loadVault` fetches, runs the 3.2 rollback check and opens the blob, `storeVault` seals and
`PUT`s the next version. The check throws `VaultRollbackError` rather than returning a flag, so
a second caller cannot forget it: there is no branch to leave unwritten, only a `catch` to leave
unhandled. The high-water mark is raised only after the blob has actually opened at the version
the server claimed.

`AddDevice.jsx` (`/add-device`, not `/devices/new`, because `API_PATHS` matches by prefix) mints
a device, seals it into the vault, then registers the public half. **That order is the reverse of
design 5.3's and is deliberate**: register-then-fail burns a `DEVICE_ID` whose `DEVICE_SECRET`
only existed in that tab, permanently; vault-then-fail leaves the secret safe and the same id
re-registerable, which is the button `Devices` offers. One order is recoverable and the other is
not. Web Serial (design 5.3 step 4, roadmap 4.5) is not built, so the completion state says so
rather than implying a device is ready.

`Devices.jsx` joins `loadVault` against `GET /devices` by `DEVICE_ID` and nothing else, in
`app/src/lib/device-list.js`. Three states: paired, unregistered (in the vault, unknown to the
server, recoverable) and orphan (registered, no vault record, so its `DEVICE_SECRET` is gone and
its records are unreadable for good). The orphan is rust, the token for a vault that will not
open, not `--alarm`, which is for something the person did or can retry. `app/src/lib/last-seen.js`
words liveness with no threshold and never as "offline"; a test asserts that absence rather than
leaving it to review.

**Phase 4.4 and 4.5 are done: provisioning reaches hardware.**
`firmware/esp32-provisioning/` is a listener sketch that does nothing but take `DEVICE_ID` and
`DEVICE_SECRET` over USB serial into the dedicated `siot` NVS partition. `AddDevice` now names,
connects, checks the board and writes, in that order, and **checks the board before minting
anything**, so a board that already belongs to another device costs nothing to discover. An
occupied board is refused by default, with an armed-by-a-second-click override behind it (see
the escape-hatch note above; the confirmation names what the write destroyed). `provisioning-protocol.js` is
the pure codec (22 tests), `web-serial.js` the transport (untestable, verified against a board).

Verified on real hardware over COM6 with a throwaway PowerShell probe: 18 protocol cases, then
a full recompile-and-upload plus hard reset after which `READ-ID` returned the same id, which
is the claim design 5.3 rests on. The browser transport is confirmed too, by hand through a
read-only page (since deleted): handshake in 26 ms, `READ-ID` twice returning the same id.

**Still unverified: `AddDevice`'s own write path end to end** (mint, vault, register, board, in
one run). It needs a signed-in session and an unlocked vault, so it is a hand test rather than
a gap in the code.

`stage-check.html`/`.jsx` is throwaway scaffolding (rule 4), still earning its place while this
screen is being iterated on: it renders every stage with fixed props, which is the only quick
way to look at an occupied board or a half-finished add. Delete it when that stops being true.

**Phase 4.9 has a backend-only slice done: `DELETE /devices/:device_id`.** Authenticated and
owner-scoped, with the ownership check in the `where` clause of the delete itself rather than a
preceding `select`, so a device changing hands between check and write cannot be deleted on the
strength of the check. 204 on success; 404 for "not yours" and "does not exist" alike, which is
also what makes the client's retry safe (the goal state is "not there", so a delete that already
landed is in it). `records` and `grants` cascade. Migration
`1785660000000_grants-device-b-index.js` adds the index `grants.device_b_id` never had: both
grant columns cascade, and Postgres does not index the referencing side of a foreign key
automatically, so a device delete was seq-scanning `grants`. Verified by hand with a throwaway
probe, 20 checks (see the 4.9 roadmap note). The rest of 4.9 is `frontend/app/` and firmware:
the per-device action surface, rename, the delete confirmation, and the optional `SIOT ERASE`.

**Phase 4.9 has its per-device surface and rename, client-side.**
`app/src/screens/DeviceDetail.jsx` at `/device/<DEVICE_ID>` (singular: `/devices` is a server
path and `API_PATHS` matches by prefix, the same collision `/add-device` and `/password` exist
to avoid). It uses the `TopBar` shell rather than a `Plate`, unlike `ChangePassword` and
`AddDevice`, because those are one focused action each and this is the app's view of a thing
that exists with several actions on it; it reads its own data, so the URL survives a reload.
Rename is an ordinary vault write that re-reads immediately before writing, and shows the
stored name back rather than what was typed. Three things came out of `Devices.jsx` on the way,
each because the second copy is what forgets something: `lib/use-vault-devices.js` (the load,
the join, and the rollback branch, carrying the vault `version` out with the document),
`components/RollbackWarning.jsx`, and `components/DeviceStateNote.jsx` (whose wrapper class is
a prop, since the same copy sits in `.device-note` on the list and in the status-panel family
on a screen of its own). `.unreadable` is the fourth member of that family, in rust, with a new
`--rust-ground` token. `lib/sequence.js` splits `last_seq` back into `boot_epoch` and
`msg_counter`, always through `BigInt`.

**Delete is built too, closing all but one of 4.9's client items.** `DeleteSection` on the same
screen runs the two deletes in the order the decision above fixes (server row, then vault), and
reads `device.state` rather than taking a flag, so an orphan collapses to the server step and an
unregistered device to the vault step without a second code path to keep in sync. Both steps are
idempotent: `deleteDevice` in `api.js` folds a 404 into success, and the vault step skips the
write when the entry is already gone, which is what makes retrying a delete that got halfway
safe. A half-done delete is not an error to recover from but a state: the device becomes
`UNREGISTERED`, the screen reloads into it, and the message says so instead of "it failed".
The confirmation is the occupied-board override's shape (not armed by default, armed by a
deliberate second click, disarmed whenever the device's state changes underneath it) and states
both costs the roadmap asks for: the readings and their key die together, and the board keeps
running because nothing here reaches NVS. The export offer (roadmap 6.4) is the one item left
open, deliberately: 6.4 does not exist, and the alternative was a dead link.

**Phase 4 is closed but for one item, and Phase 5 but for one.** 4.6's reveal is
`components/RevealCredentials.jsx`, a section on the device page between rename and delete: one
deliberate click, the three costs from design 5.3.1 stated above the values, copy buttons, and
a link to the published protocol. 4.7 is `docs/protocol.md` plus `docs/vectors/records-v1.json`.
4.9's `SIOT ERASE` is in the provisioning sketch with a compare-and-swap and no wildcard form,
and it has a caller: `components/EraseBoard.jsx` on the completed-delete state, which is the
screen that already said "provision it for another device, or erase it". Only 4.9's export
offer (blocked on 6.4) stays open.

**Phase 5 is built and verified on hardware except the last hop.** `firmware/SIoT/` reads its
credentials from the `siot` partition, derives both keys with mbedTLS HKDF, persists and
verifies `boot_epoch`, encrypts with hardware AES-256-GCM, signs with libsodium Ed25519,
encodes with TinyCBOR, and posts over a pinned TLS connection. `buildRecord()` hands back the
body without sending it, which is the seam design 6.1 wants for non-WiFi transports and is what
made the hardware test possible without a network: records built on the board were accepted by
the running server (so the server's three checks passed on bytes this machine did not build)
and decrypted by the browser's own `device_data_key`. What is untested is `WiFiClientSecure`
and the certificate pin, which is one function and needs WiFi credentials to point at.

`lib/crypto/record.js` and `lib/crypto/cbor.js` are new and are also what 6.3 needs: nonce, AAD,
signing input, encrypt, decrypt. `decryptRecord` re-checks the nonce against the `seq` before
decrypting, because the server runs that check too and the server is the party this defends
against.

**Phase 6.3 is done, closing the loop the whole product exists for: records go up as
ciphertext and come back down as readings the server never saw.**
`components/DeviceReadings.jsx` is a section on `DeviceDetail` above rename, fed by
`lib/use-device-records.js` (fetch, derive `device_data_key` from the vault entry, decrypt) and
`lib/records.js` (gaps, payload shape, value formatting; React-free and crypto-free, so
`node --test` reaches it). It is not the Phase 7 dashboard and does not pretend to be: with no
schema, a reading is a key and a value.

Three properties here are load-bearing and easy to reverse by accident. **A record that will
not open stays in the list**, counted and rendered in place, because dropping it reports a
shorter history than the device has (the same rule `vault-document.js` applies to entries it
cannot parse); a wrong key, a tampered blob, a relocated record and a mismatched nonce are one
refusal because they mean one thing to a reader. **A gap is claimed only between two records
actually held, and never across a `boot_epoch` boundary**: the counter resets on every boot and
whether a boot's first record carries 0 or 1 is the firmware's business, so a boundary is
reported as a restart, which is a true statement about the sequence and asserts nothing about
what either boot sent. And **a gap is worded as a signal, never a diagnosis**, the same rule
`last-seen.js` follows: firmware drops a record it cannot deliver rather than buffering it
(5.6), and a withholding server is indistinguishable from a device that stopped.

`GET /devices/:id/records` grew `order` (`asc`/`desc`) and `before_seq` to make this possible.
Ascending-only is right for 6.4's export and useless for a device page, where reaching the
newest record meant paging through every record before it; the index is already
`(device_id, seq desc)`. `order` is an enum mapped through a lookup rather than interpolated,
and the bounds build the `where` clause rather than defaulting to a sentinel above the uint64
range. Verified by a throwaway probe, 35 checks, including that a page stays contiguous in
`seq` between its bounds in either direction, which is what makes a gap between two rows real
and a gap at a page edge unclaimable. **Not walked in a browser**: no Chrome session was
available, same gap 4.9 recorded.

**Phase 10, device notifications, is built through 10.4.** Its three load-bearing
decisions live in ROADMAP.md 10.0 and are the kind that get reversed by accident: a
notification is an ordinary record on the ordinary path; the record type stays inside the
ciphertext and never in the AAD (a distinguishable alert record is a labelled event log, and
the accepted cost is that the server cannot trigger delivery); and a symmetric key that can
write can also read, so "notification write key" cannot mean what it sounds like.

Every record is opened through `openRawRecord` (`app/src/lib/record-keys.js`), which tries the
data key and then the notify key and tags the record's `kind`; Readings, the dashboard, the
export and the notification poll all go through it, and `readRecord` in `records.js` is the one
reading of the result. A notification sits in its device's Readings at its own `seq`, because
the two share one sequence and pulling it out would look like a gap. `components/Notifications.jsx`
on Devices is fed by `lib/use-notifications.js`: every paired device's newest page, every minute
while the tab is visible, polled alike so the request pattern says nothing about which devices
alert. `mergeNotifications` is a k-way merge, not a sort: within a device the order is the
signed `seq`, across devices the server's arrival time, and the screen says which. Read state is
`notifications_seen_through` on the vault entry (`markNotificationsSeen`, forward-only), never on
the server. 10.5 is an open decision.

**Phase 11.5 is built: a schema declares commands, and a switch sends one.** `schema.commands`
in `device-schema.js` is the allowlist for what a dashboard may send; `buildCommandArgs` refuses
anything outside it before a `command_seq` is reserved. A switch links only to the idempotent
shape (one boolean named `value`), and it keeps drawing what the device *reported*, never what
was asked for. `lib/send-command.js` is the order: re-read, check, reserve and write the vault,
then derive, encrypt, post, zero. `setDeviceSchema` keeps stored commands when given none, so a
field-only save cannot erase them. Neither phase has been walked against a server or a board.

**Phase 11 has a backend-only slice done: `POST`/`GET /devices/:id/commands` and the whole of
11.4's ack/prune.** `src/routes/commands.ts`. The write side is session-authenticated and
owner-scoped exactly like `POST /grants` (the server cannot verify `ciphertext`'s contents
either way, so ownership is the only thing worth checking); the poll side is public, alongside
`recordRoutes` and `deviceGrantRoutes`, since a device holds no session to poll with. The
delivery cursor is `device_commands.id`, a bare bigserial (migration
`1785670000000_device-commands.js`) rather than a second per-device counter: a bigserial is
already globally monotonic, which is monotonic per device for free. `POST
/devices/:id/commands/ack` reuses `POST /records`' Ed25519 verification (`src/lib/ed25519.ts`)
rather than inventing a second way to trust a device, signing `device_id(16B) || up_to(8B BE)`
and deleting every row at or below that cursor; replaying an ack prunes nothing and is not an
error, so there is no compare-and-swap to get wrong the way `last_seq` has one. `records` and
`grants` already cascade off `devices` on delete, and this table does too, checked by hand
rather than assumed. 11.1 (the `device_command_key` HKDF label) and everything past it in 11.2
and 11.3 are `frontend/lib/crypto/` and `firmware/SIoT/` work — deriving a key nothing on the
server side ever touches, and decrypting on a device that doesn't have this key yet — left for a
session that touches those. Verified by hand with a throwaway probe (deleted after use, same
pattern as every backend-only phase before it): 20 checks covering cursor ordering, cross-owner
rejection, wrong-signature rejection, ack idempotency, and partial pruning, plus a second probe
confirming the cascade delete. No automated test; `backend/` still has no test harness.

**Phase 6.4 is done, and 4.9's last client item with it.**
`app/src/lib/export-records.js` walks a device's whole history by `after_seq` and builds a
lossless JSON file and a spreadsheet-friendly CSV, with gaps, restarts and unopenable records
carried into the file rather than left on screen; `export-device.js` is the thin browser
adapter; `components/ExportRecords.jsx` is the Download section under Readings on
`DeviceDetail`, with the plaintext-on-disk cost in a `.board-note` above the buttons, the
work bar and a live count while it walks, and the object URL revoked after the download. The
delete confirmation links to it. The CSV defuses text a spreadsheet would execute. Verified
against a running server by probe; not walked in a browser. Also fixed on the way: `cbor.js` silently dropped
a reading named `__proto__`. **5.6's last hop is still open**: `WiFiClientSecure` and the
certificate pin need a WiFi network to point at, and the example sketch (which compiles
against the current library) needs the SSID and password filled in.

**Phase 7.1 and 7.2 are done: devices have declared fields, behind an allowlist.**
`lib/crypto/device-schema.js` is the schema shape and the only way to read one (`normaliseSchema`,
tolerant per field) or write one (`buildSchema`, strict); it rides on the vault entry as `schema`.
`components/DeviceFields.jsx` is a Fields section on `DeviceDetail`, between Readings and
Download, and **not in Add device**, deliberately: at pairing time every key is typed from memory,
while here the form starts from the keys the device actually sent. Readings now use a field's
label, unit and order, and show a value of the wrong declared type as what it is. Widget hints
are stored and not drawn; that is 7.3. Records are fetched once in `PairedSections` and shared
by Readings and Fields. Not yet saved against a live server from this screen.

**Phase 7.3 is done: declared fields are drawn.** `components/DeviceDashboard.jsx` is a
Dashboard section at the top of `DeviceDetail`'s paired sections, with `lib/dashboard.js` deciding
what each panel may claim. Graphs are spaced by record rather than by time and break at gaps,
restarts and unopenable records; gauges say when a value is off the dial; a toggle shows state and
cannot be pressed until 11.5. Every value is "the newest this browser has seen", dated by arrival.

**Phase 8.1 is done: grants are created from the source device's page.** `GrantAccess.jsx`
picks the recipient, states the costs design 9.2/9.3 require before anything is sent, and
seals B's data key under A's with `lib/crypto/grant.js`. The 7.4 layout is the schema's field
order, reordered from Fields; the drag-and-drop grid was left unbuilt on purpose.

**Phase 8.4 is built, not run end to end.** Revoking a grant is rotating the source's
`DEVICE_SECRET` (`RotateSecret.jsx`). The device keeps its `DEVICE_ID`; `POST /devices/:id/rotate`
rebinds `sign_pub` (password required) and returns the `seq` boundary; the vault entry keeps
retired secrets so history still opens. Routes now include `/grants` and `/devices/:id/rotate`.

The frontend suite is 257 `node --test` cases, up from 109. `device-list.js`, `last-seen.js`,
`sequence.js`, `records.js`, `provisioning-protocol.js` and `cbor.js` are React-free so the
suite reaches them directly, and `protocol-vectors.test.js` re-derives every published vector
from scratch.
The screens themselves are still uncovered, same gap as the rest of the client and all of
`backend/`.

**Phase 8.3 is built: a granted device reads its source's records (design 9.4).** A device has
no session, so `POST /devices/:id/challenge` then `POST /devices/:id/granted-records`
(`routes/granted-read.ts`, public scope): an Ed25519 signature over a stateless, single-use
challenge, the source id and the page bounds, authorized by the grant row. The records query is
shared with the owner's route in `lib/record-page.ts`. Firmware has `readGranted` and
`readGrantedLatest`; run on a PC against the live server with Arduino stand-ins, **not yet
compiled for the ESP32 or run on a board**. Open: a co-grantee working with the server
could forge a source's records to a reader, because the grant carries no public key.

**End-to-end walk, 2026-12-04**: the UI flows from add device through rotate and delete passed
against the dev servers with a stubbed Web Serial board (ROADMAP.md lists what was covered).
`app/src/lib/delete-device.js` now holds the two-step delete. The backend suite is 36 cases and
the frontend suite 265.
