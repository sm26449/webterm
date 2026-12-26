# Signed launch: "Open terminal" from an external control plane

Status: **built** (2026-12-22, released in 3.13.0): `gateway/app/launch.py`, `launch_api.py`,
`frontend/src/lib/launch.ts`, rule [INV-16](INVARIANTS.md#inv-16), tests `tests/signed_launch_test.py`.
User-facing description: [INTEGRATION-KOLOKAT.md](../INTEGRATION-KOLOKAT.md#open-terminal-from-another-system).
Requested by Kolokat, the author's hosting control plane (not public yet; see [INTEGRATION-KOLOKAT.md](../INTEGRATION-KOLOKAT.md)), in its brief 551, section B. The owner chose the signed launch over a plain deep
link on 2026-12-22.

## What it does

A person is signed in to Kolokat and clicks **Open terminal** on a machine. Their browser lands
in EverShell, already signed in as *their own* EverShell account, on the "New session" launcher
of that host. They don't sign in to EverShell a second time.

This is a **second way to sign people in**, next to the password, passkeys and OIDC SSO. Whoever
holds the launcher's private key can sign in as any account that the launch can map to. The
whole design is about limiting that.

## Flow

```
Kolokat (holds Ed25519 private key)          Browser                        EverShell gateway
  builds assertion (JWS, EdDSA, exp ≤ 60 s)
  ─── redirect to https://gw/launch#a=<JWS> ──▶
                                              /launch page (static, no
                                              secret in the URL path or query)
                                              reads the fragment, clears it
                                              ─── POST /api/launch {a} ─────▶ verify, map, single-use
                                              ◀── cookie + {next: "#/new/<id>"}─
                                              (2FA step if the account has one)
```

- **Fragment, not query.** `#a=…` never reaches the gateway's or Traefik's access logs, nor the
  `Referer` header. The page posts it to `POST /api/launch` (same origin, JSON). This keeps
  `security.refuse_credentials_in_url` true for the launch too.
- **The assertion** (JWS compact, `alg: EdDSA`, verified with PyJWT, already a dependency):
  `iss` (configured issuer), `aud` (= `WEBTERM_PUBLIC_URL`), `sub` (stable person id in Kolokat),
  `email`, `host` (`external_id`), `act` (`terminal`; `files` and `session:<id>` later), `jti`,
  `iat`, `exp`. Refused if: bad signature, unknown `kid`, wrong `iss`/`aud`, `exp - iat > 60`,
  expired (30 s clock skew), `jti` already seen, or the account/host checks below fail.
- **Single use:** `jti` is stored in a new table `launch_jti(jti PRIMARY KEY, exp)` and swept
  after `exp`. The insert is the claim (a unique-key violation = replay).
- **Refusals are uniform:** every failure answers `401 launch.invalid` ("this launch link is no
  longer valid; sign in to EverShell") and the page falls through to the normal sign-in, which
  then still opens the host (the plain deep link `#/x/<external_id>` comes with this work).
  The exact reason goes to the audit log, never to the browser.
- **Rate limit:** reuses the login limiter (`security.login_allowed` / `record_login_failure`)
  keyed on the client IP.

## Fixed rules (not open)

1. **No just-in-time accounts.** A launch only signs in to an account that already exists and
   is not disabled. The rule that picks it is decision D2.
2. **Authorization is unchanged.** The launch only signs the person in. Roles decide which
   hosts they see and whether they may open a shell. Hosts marked *Require 2FA* still ask for
   step-up (INV-06). Revealing secrets and changing access still ask for re-authentication.
3. **The host must exist and the account must be allowed to open sessions on it**, or the
   launch lands on the dashboard with a "you don't have access to this host" toast. It does not
   reveal whether the host exists to someone without access.
4. **An existing EverShell session in the browser:** if it belongs to the same account, no new
   session; just navigate. If it belongs to *another* account, refuse and say so (prevents
   login-CSRF: someone sending you their own Kolokat launch link to drop you into their account).
5. **Audit:** `launch` as a new login method (`security.LOGIN_METHODS`): "signed in by launch
   from <iss> for <sub>, host <name>". New-device and new-login alerts fire as for any login.
6. **Off by default.** Nothing changes until a launcher key is configured.

## Decisions (owner, 2026-12-22): D1 (b), D2 (b), D3 (b), D4 (a)

- Owners can't be launched (checked at every launch, not only when linking).
- A Kolokat identity (`iss` + `sub`) signs in only to an account linked to it once by hand.
  Linking starts in EverShell and is confirmed by the launcher (see "Linking", below; the first
  design, "confirm the link after a launch", could be phished and was replaced after review).
  Linking is refused for Owners. People see and remove their links in their account settings.
- If the account has TOTP or a passkey, a launch that creates a new session asks for it.
- The trusted keys come from the environment / a file, never from Settings.

The options as they were put:

- **D1. What may a launched session do?** (a) A normal full session, like an SSO sign-in.
  (b) The same, but **Owners can't be launched**: an Owner signs in to EverShell directly, so a
  leaked Kolokat key can't produce an Owner session. *Recommended: (b).*
- **D2. Which account does a launch map to?** (a) The account with the same email (verified
  match, like SSO adoption). (b) Only accounts linked once by hand (a person's first launch asks
  them to sign in normally and confirm the link; later launches go straight through).
  *Recommended: (b).* With (a), anyone who can set an email address in Kolokat can become that
  EverShell account. With (b), the key alone is not enough to sign in as someone who never linked.
- **D3. Second factor.** (a) Trust Kolokat: no EverShell 2FA at launch. (b) If the account has
  TOTP or a passkey, ask for it once when the launch creates a new session (not when a session
  already exists). *Recommended: (b).* A launch then saves the password, not the second factor.
- **D4. Where the trusted public key lives.** (a) Environment / file
  (`WEBTERM_LAUNCH_ISSUER`, `WEBTERM_LAUNCH_PUBKEY_FILE`, more than one key for rotation), the
  same as the integration webhook secret. (b) Settings, Owner only, with re-authentication.
  *Recommended: (a).* Kolokat deploys EverShell as a service anyway, and someone who takes over
  an Owner session in the browser cannot add their own launcher.

## Build outline (after the decisions)

- `gateway/app/launch.py` (verify + map + jti), `launch_api.py` (`POST /api/launch`, in
  `authz.PUBLIC` with a reason; lockstep: `main.py`, `ROUTERS` in the route tests, Appendix A
  of `ROLES-AND-SSH.md`, `_AUTH_ENTRY` CSRF guard), `db.SCHEMA` table, config keys.
- Frontend: `/launch` handling in `main.tsx`/`App.tsx`, the `#/x/<external_id>` route, the 2FA
  step reusing the login form, i18n in both catalogs.
- `docs/design/INVARIANTS.md`: a new rule for D1–D3 once decided.
- Tests: signature, alg confusion (`none`, HS256 with the public key as secret), audience,
  expiry, lifetime cap, replay, disabled account, Owner (D1), unlinked account (D2), other
  account already signed in, uniform refusal, rate limit, audit lines. The integration OpenAPI
  document gets the assertion format for Kolokat.
- Independent security review before release.

## As built (after the independent review, 2026-12-22)

### Linking (replaces "confirm after the first launch")

The review found that an auto-opening "link this identity?" dialog can be phished: an attacker
sends a signed-in victim their own fresh `/launch#a=…` link, the victim confirms, and the
attacker's identity now signs in to the victim's account. Linking therefore starts only in
EverShell and the launcher must prove the identity belongs to the person in **this** browser:

1. Settings → Account & security → Sign-ins from other systems → **Link account from another
   system** (shown only when `WEBTERM_LAUNCH_LINK_URL` is set). It asks for re-authentication
   (password, or SSO / passkey, plus the second gate) and is refused for Owners.
2. The gateway creates a random nonce (single-use, ≤10 minutes) bound to the user **and** the hash
   of the current web-session cookie, and sends the browser to
   `WEBTERM_LAUNCH_LINK_URL?nonce=<nonce>&aud=<WEBTERM_PUBLIC_URL>`. The nonce is not a
   credential (it links nothing without the launcher's signature *and* this session), so the query
   string is fine.
3. The launcher signs the person in on its side and sends the browser back to
   `/launch#a=<JWS>` with `act: "link"` and `link_nonce: <nonce>` (no `host`).
4. `POST /api/launch` links (`iss`, `sub`) only if the nonce exists, is unexpired and unused, the
   request carries the session it was bound to and the user matches. The nonce is consumed by any
   attempt. The page returns to the settings section with a toast.

An unlinked identity gets the uniform `401 launch.invalid`; the page adds a generic hint ("if you
have not linked your account yet, sign in and link it in Settings").

### Confirmation before a new session (review L1)

A launch that would create a new session never sets the cookie in the answer to the assertion.
`POST /api/launch` returns a single-use ticket (5 minutes) with the account email and issuer; the
page shows "You are being signed in to EverShell as <account> via <issuer>" with Continue / Cancel
(or the TOTP / passkey step when the account has one, with the same line), and only
`POST /api/launch/verify` sets the cookie.

### Other review fixes

- `/api/launch/verify` reserves the IP attempt synchronously right after the rate gate (L2).
- The browser never takes the host from the unverified assertion; only from the server's answer (L3).
