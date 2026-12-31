# Behaviour the cove fork promises to cove

This file lists the fork behaviour cove depends on. A change here is a change
to a contract: tell cove before it lands.

## SSO failure: `login_error` and `retry_after` on the caller's `next`

When an SSO login started with a `next` query parameter, a failure at the SSO
return (`/@warpgate/api/sso/return`) sends the browser back to that `next`
instead of to the `/@warpgate` login page.

Only a safe `next` qualifies: a site-relative path starting with a single `/`
(not `//`, not `/\`, not an absolute URL), and still one once
percent-decoded, however many times it was encoded. A `next` is split once,
as received, into its path, its query and its fragment (a `%3F` or `%23`
never starts a new part), and each part is checked at every decoding. A part
is refused if any layer of it holds a backslash, an encoded `\` (`%5c`, in
either case), a control character or an `@`, the one `@` allowed being the
leading one of Warpgate's own `/@warpgate` path. The path and the fragment
also refuse an encoded `/` (`%2f`); the query alone may carry one, so an
OAuth `redirect_uri` can travel in it
(`/oauth/authorize?...&redirect_uri=http%3A%2F%2F127.0.0.1%3A59716%2Fcallback`).
The redirect carries `next` as received, not decoded and re-encoded. It goes to the
origin the SSO return URL named, so `next` can never carry the browser
off-site. The same check applies to the `next` of the sign-in handoff's
begin route (see "Starting a sign-in from a target's host").

Every SSO entry (`/sso/auto-start` and `/sso/providers/{name}/start`) also
takes an absolute `next`: an `https://` URL whose host is either the
control-plane host (`http.external_host` when set, else `external_host`),
matched exactly, or the cookie domain (`external_host`) or a whole-label
subdomain of it (`a.example.com` for `example.com`, never `badexample.com`).
The control-plane host's port must be the one written in `http.external_host`
if it has one, else `http.external_port`, else the listen port (8888 by
default). The cookie domain and its subdomains take `http.external_port`, else
the listen port; a port written in `external_host` does not count. An `https`
URL with no port means 443. Plain `http`, user info, `//host`, a
trailing dot or empty label, an IP address, a backslash or whitespace, and any
other host or port are refused. `/sso/auto-start` drops a refused `next` at
once; the SSO return checks it again, and a refused one lands the browser on
the login page. An allowed absolute `next` is followed in its canonical form
(lower-case host, punycode).

A failure of the sign-in does not carry `login_error` or `retry_after` to an
absolute `next`: those go only to a relative `next`. After a failure with an
absolute `next` the browser goes to `/@warpgate?login_error=...`, or gets an
error response where the code could not be verified.

### Parameters

| Parameter     | When                         | Value                                   |
|---------------|------------------------------|-----------------------------------------|
| `login_error` | every SSO failure            | one of the four codes below             |
| `retry_after` | only with `ip_blocked`       | integer seconds until the IP is unblocked |

`retry_after` is the time left on the client IP's login-protection block,
rounded down to whole seconds, and `0` if the block has just expired. It is
never sent with any other code.

### Codes

The set is exactly these four. A new code is a new contract.

| Code               | Meaning                                                                 |
|--------------------|-------------------------------------------------------------------------|
| `ip_blocked`       | Login protection rejected the credential because the client IP is blocked. |
| `sso_failed`       | Any other SSO validation failure: bad or missing state or code, unverified e-mail, a rejected credential. A locked account is reported as `sso_failed`, so an unproven caller learns nothing about lock status. |
| `no_matching_user` | SSO succeeded but no Warpgate user matches the identity, its e-mail matches several, or its subject belongs to a user with another e-mail (see "Which user an SSO sign-in is"). |
| `access_denied`    | The user exists but is not allowed in (for example the user's allowed IP range excludes the client). |

Warpgate logs the real underlying reason server-side.

### Rules

- Any `login_error` or `retry_after` already present in `next` is removed
  before the new ones are appended, so the caller cannot forge either.
- The parameters are appended with `&` if `next` already has a query, else `?`,
  and always before a `#fragment`.
- Without a safe `next` (none given, or an unsafe one) nothing changes: the
  browser goes to the `/@warpgate` login page with a free-text `login_error`,
  and no `retry_after`.
- A failure before the SSO handshake is found (no `state`, no `code`, no active
  SSO process) has no `next` to return to and takes the fallback.
- An existing Warpgate session cookie may survive a failed retry. Treat a
  request that arrives with `login_error` as a failure whatever the session says.

### A fifth outcome: 403 for a ticket session

A browser session opened with a ticket never signs in, by any route, so it
never becomes a user session. Each of these answers `403 Forbidden` with a
plain-text body (sign out, then sign in with single sign-on), and stores and
changes nothing:

- the SSO start: `/@warpgate/api/sso/auto-start` (with or without `force`)
  and `/@warpgate/api/sso/providers/<name>/start`, and the login page's own
  auto-redirect;
- the SSO return (`/@warpgate/api/sso/return`), checked before the handshake
  is looked up, so the session stays a ticket session;
- the completion of any other sign-in: password, OTP, passkey.

This is not a `login_error` code and is never sent to `next`: the browser
gets the 403 itself. The four codes above are unchanged.

## Always start SSO: `/sso/auto-start?force=1`

`GET /@warpgate/api/sso/auto-start?force=1` starts SSO even when the browser
is already signed in, and whether or not `sso_auto_redirect` is on.

| Query      | Meaning                                                              |
|------------|----------------------------------------------------------------------|
| `force`    | Only the exact value `1` turns this on. Anything else: today's behaviour. |
| `provider` | Optional, used only with `force=1`: the SSO provider's name, compared exactly. |
| `next`     | Where the browser returns after the sign-in; the safe-redirect rule above applies, an unsafe one is dropped. |
| `login`    | `login=password` still wins: the login page with the password form, no SSO. |
| `login_error` | Any value on this URL itself has the same effect as `login=password`, so a failed return never loops back into SSO. |

With `force=1`:

- a configured `provider` is started (302 to the identity provider);
- with no `provider` and exactly one configured, that one is started;
- an unknown `provider`, or none named among several, gets the login page
  (302 to `/@warpgate#/login`, with `next`), never an error;
- a ticket session gets 403 (above);
- a return with no fresh stamp is refused: it always ends on Warpgate's own
  `/@warpgate` login page with a `login_error` text that names the cause, and
  never on `next`, whatever kind `next` is (relative or absolute). The two
  texts are "Forced sign-in refused: the SSO provider sent no sign-in time"
  (no `auth_time`) and "Forced sign-in refused: the SSO provider did not sign
  you in again" (an `auth_time` that gives no new stamp; see "What
  `last_sso_at` means"). Warpgate logs the cause. These are Warpgate's own
  outcomes, not codes: cove consumes none of them, so a `force=1` that comes
  back succeeds only with a fresh stamp;
- the authorize request carries `prompt=login` (except where the provider
  type rejects it; see the per-provider paragraph below) and no `max_age`, so
  an identity provider that honours it asks the user to sign in again rather
  than resume its own session (`max_age=0` is not sent: some providers treat
  it as "sign-in required" however recent the sign-in, and never complete the
  flow). Every other SSO start (the login page's
  provider buttons, the auto-redirect) never sends `prompt`, and sends
  `max_age` in seconds when HTTP step-up is configured, nothing otherwise. That `max_age` is
  `step_up_interval.http` less a margin of a quarter of it (at most one hour),
  never below zero, so a login the provider takes as recent is stamped fresh
  for at least the margin after the return, and never outlasts the interval.
  The return applies the same value: a stamp not newer than now less that
  `max_age` does not count as recent;
- every SSO start, with or without `force=1` and with or without HTTP step-up,
  also sends the OpenID Connect `claims` parameter
  `{"id_token":{"auth_time":{"essential":true}}}`, for providers that include
  `auth_time` only when asked, so a forced return with no `auth_time` means
  the provider ignored the request. SSH-only step-up sends no `max_age`.

Per provider type:

- **Google** rejects `prompt=login`, so a `google` provider gets the `claims`
  parameter on every start and `max_age` under HTTP step-up, never `prompt`. Google does not support Google
  Account reauth requests
  (developers.google.com/identity/siwg/security-bundle); `max_age` is not
  among Google's documented authorize parameters, and `prompt` allows only
  `none`, `consent` and `select_account`
  (developers.google.com/identity/openid-connect/reference). Google returns
  `auth_time` only when the Google app is In production, Verified, and has
  "Session age claims" turned on (Settings > Advanced Settings), in addition
  to the `claims` request. What users see: on Google, `force=1` always
  fails. A `force=1` start sends Google neither `prompt` nor `max_age`, and a
  `force=1` return is accepted only with an `auth_time` from after the flow
  began (see below), which Google cannot be made to produce, so cove refuses a
  request that needs a fresh sign-in through Google. Under HTTP step-up, where Google
  does report `auth_time`, a user whose Google session is older than the
  `max_age` and whose Warpgate session holds no recent stamp gets `sso_failed`
  on every plain start until they sign out of Google; retrying does not help.
  Where Google reports no `auth_time` at all (the default for a Google app),
  no Google sign-in ever stamps. Under HTTP step-up it succeeds only on a
  session that already holds a recent stamp for the same user, which only a
  return that carried `auth_time` (another provider) can have written; with
  Google as the only provider, nobody can sign in, and signing out of Google
  does not help.
  Do not turn on HTTP step-up when Google is the only SSO provider: Google
  rejects `prompt=login`, so it gets no `prompt`, and it does not document
  `max_age`, so it cannot be made to ask the user to sign in again.
- **Apple** gets `claims` on every start, `max_age` on every HTTP step-up
  start, and `prompt=login` (no `max_age`) on `force=1`. Whether Apple honours them is
  unverified.
- **Entra** (`azure`) and `custom` providers are treated the same way: `max_age`
  on every HTTP step-up start and `claims` on every start, and
  `prompt=login` (no `max_age`) on `force=1`. Whether they honour them, and
  whether they report `auth_time`, is the provider's behaviour.

Confirm each provider (Google, Apple, Entra and every `custom` one) before
turning HTTP step-up on. Check a plain step-up start as well as `force=1`:
every start sends `claims`, and every start under HTTP step-up also sends
`max_age`, so a provider that rejects `claims` would break every sign-in, not
only the `force=1` ones.

The return stamps the session's `last_sso_at`. A password, OTP or passkey
sign-in never does, so `?login=password` never makes a session fresh.

### What `last_sso_at` means

`last_sso_at` means "the identity provider says the user last signed in at
time t". Warpgate stamps it, at an SSO return, from the `auth_time` claim of
the ID token that return exchanged, never from its own clock
(`warpgate-core/src/auth/step_up.rs`, `sso_stamp`). That token is bound to the
handshake by its single-use `state` and its `nonce`, so a token from another
handshake is refused and never stamps. The stamp is written only when:

- `auth_time` is present, and at most 120 s ahead of Warpgate's clock (a
  later one is ignored; one within the 120 s is clamped to now);
- for a `force=1` handshake the window is tighter: `auth_time` is within 30 s
  of the handshake's start (an identity provider that ignored `prompt=login`
  and sent an old sign-in time does not advance the stamp) and at most 30 s
  ahead of Warpgate's clock, and it is stamped exactly as given, never
  clamped to now;
- it is later than the stamp the session already has, so a stamp never moves
  backwards.

Otherwise a plain return still signs the user in and leaves the stamp as it
was, with one exception: when HTTP step-up is on and the session would be left
with no recent stamp (newer than now less the `max_age` above), the sign-in is
refused (the `sso_failed` return), before the credential is submitted. A
`force=1` return is stricter, with or without step-up: if it yields no new
stamp (`auth_time` absent, not a number, more than 30 s ahead, more than 30 s
before the handshake began, or not later than the session's existing stamp) the
sign-in is refused before the credential is submitted and nothing is written.
It ends on `/@warpgate` with a `login_error` text naming the cause (no sign-in
time, or not signed in again), never on `next`. This holds with step-up off
too, so any `force=1` return can end that way. An
identity provider whose clock is more than 30 s behind Warpgate's reports an
`auth_time` more than 30 s before the handshake began, so every `force=1`
against it fails until the clocks agree. A different user's return never
inherits the session's stamp.

Known limit: a sign-in whose age is exactly the `max_age` can be refused once
and pass on retry. The return counts a stamp as recent only when it is strictly
newer than now less `max_age` (`is_recent_enough`), while an identity provider
treats a login exactly that old as still recent and resumes its session. The
retry is older than `max_age`, so the provider asks for a new sign-in, which
passes.

Known limit: an identity provider that answers `prompt=login` from its own
session, without asking the user to sign in again, returns the
same `auth_time` as before. That is not later than the session's stamp, so a
`force=1` step-up is refused with the "did not sign you in again" text on
`/@warpgate`. The user must sign in again at the identity provider (sign out
there, or end its session) and retry.

An identity provider that does not return `auth_time` never stamps; with HTTP
step-up on, its users cannot sign in. Confirm that the provider returns
`auth_time` after `prompt=login` before relying on it.

Another site can still navigate the browser through `/sso/auto-start?force=1`
(an unauthenticated GET; the session cookie is `SameSite=Lax`, so it is sent
on a top-level navigation). `force=1` asks the provider to make the user sign
in again, so no stamp is refreshed without a fresh sign-in, but a user who is
shown that prompt may complete it. `last_sso_at` is still not an
intent token and not a CSRF token: a verifier (cove) must keep its own CSRF
check and must not read a recent `last_sso_at` as proof that the user chose
this action.

Cove's side: for one request that needs a fresh sign-in, start one `force=1`
round. If the statement from the session it returns to does not carry a
`last_sso_at` of at least cove's own request start less 30 s, refuse the
request; do not start a second round. The 30 s figure assumes cove's clock
agrees with Warpgate's: a clock that runs ahead of Warpgate's shrinks the
window, one that runs behind widens it. The signed statement
carries no `auth_time` of its own.

## Signed session statement: `x-warpgate-session-freshness`

An HTTP target with `signed_statement` on (a boolean in the target's HTTP
options, off by default, settable through the admin API or GitOps) receives, on
every proxied request from a browser session that signed in as a user, one
header:

    x-warpgate-session-freshness: v1.<kid>.<payload>.<sig>

It is set last, after the target's configured headers and URL credentials,
with one copy upstream, on plain and WebSocket requests. A request with no
signed-in session (and the public-target bypass) carries none; so does a
Warpgate with no statement key. The admin API refuses a configured header
whose name starts with `x-warpgate-` (case-insensitive).

A session started with a ticket carries none, even when it was a user session
before: a ticket for the same user, presented on a user session, makes it a
ticket session, and its `last_sso_at` is cleared. A target bound to a host
(`external_host` non-empty) outside Warpgate's own external host and its
subdomains (the session cookie domain) carries none either, for anyone; one
bound to that host or a subdomain of it is treated like any other target
(whole DNS labels, case-insensitive, one trailing dot and any port ignored).
If Warpgate's own host cannot be determined, a bound host gets none. The statement is
made only while the session's authorization is a user's, so `auth` is always
`user`; the field is kept so a verifier need not guess.

`payload` is base64url (no padding) of JSON with exactly these 11 keys, in this order, each exactly once:
`aud` (target id), `sub` (user id), `name` (username), `auth` (always
`user`), `last_sso_at` (Unix seconds or `null`), `iat`, `exp` (`iat` + 30),
`jti`, `m` (method), `p` (upstream path and query as forwarded), `sh` (session
hash or `null`). Only `last_sso_at` and `sh` may be `null`. A verifier rejects
a payload with a missing key, a repeated key, any other key (so there is no
`tid` and no `auth_time`), or a `jti` that does not decode to exactly 16 bytes.
Check this on the text as received: a JSON parser that keeps the last of two
equal keys hides a repeat.

- `jti` is base64url (no padding) of 16 bytes from the operating system's
  random number generator, new for every statement, inside the signed bytes.
  A receiver keeps a replay cache keyed on `(kid, jti)`, holding each entry
  until `exp` plus any clock leeway the verifier allows (at least the 30
  seconds a statement lives), and refuses a statement it has already seen. The
  cache is shared across verifier replicas: one shared store, not one per
  process.
- `last_sso_at` is the identity provider's sign-in time (the ID token's
  `auth_time`), as in "What `last_sso_at` means" above. No other sign-in time
  is in the statement: there is no `auth_time`.
- `sh` is base64url (no padding) of SHA-256 over the length-prefixed
  `cove-session-hash-v1` and the Warpgate session id in hyphenated lowercase;
  `null` when the browser session has no id.
- `sig` is base64url (no padding) of the 64-byte Ed25519 signature over, for
  each of `cove-session-freshness-v1`, `kid` and the `payload` text exactly as
  sent: a 4-byte big-endian length, then the bytes.
- `kid` is base64url (no padding) of SHA-256 of the raw 32-byte public key.

A verifier checks the version, looks `kid` up among the keys it pinned,
verifies the signature over the bytes it received, then reads the payload,
and checks `aud`, `m`, `p` and `exp` against its own request. A verifier must
check `auth == "user"` before it trusts `last_sso_at`: a statement with any
other `auth` says nothing about a fresh sign-in. Even then `last_sso_at` only
says the identity provider reported the user's last sign-in at that time (see
"What `last_sso_at` means"); it does not show the user's intent, and the verifier's own CSRF check stays.

### Keys

`GET /@warpgate/api/statement-keys` (no authentication; a host bound to a
target, and an unbound host under `external_host`, answer 404) returns `[{kid, alg: "Ed25519", public_key, signing}]`;
`signing` is true for the one key that signs. The list is empty, and nothing
is signed, when `WARPGATE_ENCRYPTION_KEY` is not set. The private half is
stored encrypted, never shown by any API, UI or log.

Rotation is on the host: `warpgate statement-keys list | add-next | promote
<kid> | retire <kid>`. Publish first: `add-next`, pin the new key in every
verifier, `promote` (the signing key becomes `retiring`), wait at least 5
seconds, then `retire` the old one. Each running node keeps its signing key
cached for up to 5 seconds, so it can still sign with the old key just after
`promote`; `retire` deletes the key at once, and a verifier that has dropped it
refuses those statements. `promote` refuses while a `retiring` key exists;
`retire` refuses the signing key. `retire` does not enforce the 5 second wait
after `promote`: an early `retire` deletes the key while a node may still sign
with it, and those statements fail closed at a verifier that has dropped the
key.

### When the encryption key does not match

A start creates, imports and re-encrypts nothing if one of these holds:

- a stored secret is encrypted and `WARPGATE_ENCRYPTION_KEY` is not set;
- one of the gateway's own keys (an SSH host or client key, a statement key)
  cannot be read with `WARPGATE_ENCRYPTION_KEY` or
  `WARPGATE_ENCRYPTION_KEY_OLD`;
- there are encrypted secrets and none of them can be read with those keys.

Then there is no new SSH host or client key, no statement key, no encryption of
plain values and no GitOps sync, except one an administrator starts. The web
listener and sign-in still start. SSH stays down while a stored host key cannot
be read. One error in the log names the unreadable secrets. To get out of it,
restart with the key the secrets were stored with; what is missing is then
created. If they were stored with several keys, set the current one and list the
others, separated by commas, in `WARPGATE_ENCRYPTION_KEY_OLD`.

**Before you remove the old key after a change,** restart Warpgate once more with
both keys set. Each start stores again, with the current key, whatever is still
stored with an old one, and logs `(Re)encrypted … credential(s) with the latest
key` if there was any. Remove the old key from `WARPGATE_ENCRYPTION_KEY_OLD` once a
start has logged neither that line nor `Delaying credential encryption` nor a
secret it could not decrypt.

If the encryption key of an SSH client key is lost for good, an administrator
deletes or replaces that client key. Those an administrator has added count as
the gateway's own keys too.

Any other secret that cannot be read, such as one target's password, stops
nothing but its own use as long as another secret can be read: it is named in
the log and in the admin warnings. A database with no encrypted value is not
affected.

### Shared test vector

Seed: the 32 bytes 0, 1, ..., 31. Session id
`01234567-89ab-cdef-0123-456789abcdef`. Fields: `aud`
`6f1b0c3e-0000-4000-8000-000000000001`, `sub`
`9a7e5b2c-0000-4000-8000-000000000002`, `name` `alice`, `auth` `user`,
`last_sso_at` 1795000000, `iat` 1795000100, `exp` 1795000130, `jti` the 16
bytes `0xA5` (`paWlpaWlpaWlpaWlpaWlpQ`), `m` `POST`, `p`
`/vms/dev/delete?confirm=1`.

- public key: `A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg`
- `kid`: `Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw`
- `sh`: `csYevRtBmdkph9kYTknQH15jWwvnGD8dkDC7ixc-y2I`
- header value (accept):

```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJzaCI6ImNzWWV2UnRCbWRrcGg5a1lUa25RSDE1ald3dm5HRDhka0RDN2l4Yy15MkkifQ.uMiCuNaQvmp4o1EhcG1nAlRZSMB9KWAsVLOf0raV4Ac4rH7g6QCMPxDu84VkRz5SMMAya77y09S5S52ZQZygDw
```

Same fields with `last_sso_at` `null` and `sh` `null` (a password sign-in on a
browser session with no session id); accept:

```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjpudWxsLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJzaCI6bnVsbH0.6quPIPTzEvC7xdK8SXvc4vUo1xjOWYShKvJDMs7FyJCOpv4Sttou5oMDodRPqZZ79auxivVlzs8o7FU6ynJuBw
```

Signed with the same key, correct signatures, but refuse each: the payload
breaks the 11-key rule.

- `missing_jti`: no `jti` (10 keys).
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwibSI6IlBPU1QiLCJwIjoiL3Ztcy9kZXYvZGVsZXRlP2NvbmZpcm09MSIsInNoIjoiY3NZZXZSdEJtZGtwaDlrWVRrblFIMTVqV3d2bkdEOGRrREM3aXhjLXkySSJ9.LlWIYgZU1-DrGdhAGyH2qpBo9KK-TYJLNPiVtLAMlMrL8ilgWVJBHRqZM2bLxwbHzFbzdRCIzpy_EU08NkmrDA
```
- `duplicate_m`: `m` twice (12 entries).
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJtIjoiR0VUIiwic2giOiJjc1lldlJ0Qm1ka3BoOWtZVGtuUUgxNWpXd3ZuR0Q4ZGtEQzdpeGMteTJJIn0.FTUDKcyMFenG1CGdLFDKDVuIfNSE8c36qmLwzdFDlU5u7QVVrqTNMW-Xcny_15F_Ewny1VQOh40pya40T8qeDA
```
- `duplicate_m_for_missing_sh`: `m` twice and no `sh` (11 entries, wrong set).
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJtIjoiR0VUIn0.T9VZ1vDmIVsJGhs-JzUIIuv7irHuHt0iEoXyPXGbZ_fZu7m3RPmbwCQbK851TaMZ2-QHh2qyeMDKuvLkhQpoAw
```
- `extra_tid`: an extra key `tid`.
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJ0aWQiOiJ0Iiwic2giOiJjc1lldlJ0Qm1ka3BoOWtZVGtuUUgxNWpXd3ZuR0Q4ZGtEQzdpeGMteTJJIn0.mp4oOH_lLO2uil8-pbN3uSK5Et-SDDk2WnnelimGXv4cY_NjR8B5ZExQp6Fv8hWB8C0xKuPk9ySviLEzfln3Bg
```
- `null_name`: `name` is `null`.
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjpudWxsLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2xwUSIsIm0iOiJQT1NUIiwicCI6Ii92bXMvZGV2L2RlbGV0ZT9jb25maXJtPTEiLCJzaCI6ImNzWWV2UnRCbWRrcGg5a1lUa25RSDE1ald3dm5HRDhka0RDN2l4Yy15MkkifQ.3SToDp5y6Uu_vKJeul7Wj6p9NEuJRCUqSlb_YFIvUNLA_DrcGntx6J-2NdlurPh2RZ-sdjqTqn8NsUHL6LkSBA
```
- `short_jti`: `jti` decodes to 15 bytes.
```
v1.Vkdap1RjR0wChd9dvyvKtz2mUTWIOem3dIGy6rEHcIw.eyJhdWQiOiI2ZjFiMGMzZS0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJzdWIiOiI5YTdlNWIyYy0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDIiLCJuYW1lIjoiYWxpY2UiLCJhdXRoIjoidXNlciIsImxhc3Rfc3NvX2F0IjoxNzk1MDAwMDAwLCJpYXQiOjE3OTUwMDAxMDAsImV4cCI6MTc5NTAwMDEzMCwianRpIjoicGFXbHBhV2xwYVdscGFXbHBhV2wiLCJtIjoiUE9TVCIsInAiOiIvdm1zL2Rldi9kZWxldGU_Y29uZmlybT0xIiwic2giOiJjc1lldlJ0Qm1ka3BoOWtZVGtuUUgxNWpXd3ZuR0Q4ZGtEQzdpeGMteTJJIn0.0pdcx6NyS6DRj4xlvmmsydOnPfm0uWHlCZUHdXH6Bl--3SfRixQy9j840ui9nhBgZzDaXeZnO-O-kKFBDRxACg
```

## SSO sign-in returns to the control-plane host

An SSO provider whose `return_url_domain` is `external_host` (the default)
sends the browser back to the control-plane host, not to the global
`external_host`. The control-plane host is `http.external_host` when it is
set, otherwise `external_host`.

- **The redirect URI Warpgate sends to the identity provider** is
  `https://<control-plane host>[:<port>]/@warpgate/api/sso/return`. The port
  is the one written in `http.external_host`, else `http.external_port`, else
  the HTTP listener's port, and is left out when it is 443. (With a
  `return_url_prefix` other than the default `@`, the path is
  `/<prefix>warpgate/api/sso/return`.)
- **What operators do on upgrade:** where `http.external_host` names a host
  other than `external_host` (for example `warpgate.<base>` beside
  `<base>`), register that redirect URI, on the control-plane host, with the
  identity provider *before* taking the release, and keep the old one
  (`https://<external_host>[:<port>]/@warpgate/api/sso/return`) registered
  until you no longer need to roll back. Until the new URI is registered,
  every SSO sign-in fails at the provider. Where `http.external_host` is
  unset, nothing changes.
- **A sign-in starts on the control-plane host only.** On any other host,
  `GET /@warpgate/api/sso/providers/<name>/start` answers 400, and
  `GET /@warpgate/api/sso/auto-start` sends the browser to that host's login
  page instead of the provider. On a host bound to a web target neither
  route exists (404; see "What a target's page can do on its own host"); a
  browser there starts its sign-in through the handoff's begin route (see
  "Starting a sign-in from a target's host").
- **Where the browser lands afterwards:** the post-login redirect, and the
  `login_error` redirect of an SSO failure (see "SSO failure"), go to the
  control-plane host's origin, never to the host the visitor came from. A
  `next` of `/cove/login` lands on `https://<control-plane host>/cove/login`.
- Providers with `return_url_domain: host_header` are unchanged: they
  return to the host the sign-in started on.

## Recordings a separate reader can read: `--recordings-keep-group-read`

By default Warpgate sets each recording directory to exactly `0700` and each
recording file to exactly `0600`. That also zeroes the mask of any POSIX ACL,
so no other user can read a recording, whatever ACL the deployment set.

With `--recordings-keep-group-read`, Warpgate secures the recordings tree by
removing bits instead: the recordings root, the session directory and the
recording directory become `current & 0750`, and each recording file it opens
becomes `current & 0640`. It never adds a bit. New directories are created at
most `0750` and new files at most `0640`, so nothing is born wider, even under a
default ACL, where the kernel ignores the umask. The flag does nothing with
`--skip-securing-files`, and nothing outside the recordings tree changes: the
config, database and TLS files are still set to exactly `0600`.

The recordings tree is the disk backend's recordings directory or, with the S3
or Azure backend, the local scratch directory that buffers recordings while they upload
(`data/recordings-scratch` unless `scratch_path` is set). The flag covers either
the same way.

With the flag, `warpgate run` refuses to start unless the process umask covers
`0077` (for example `UMask=0077` in the service unit). Every access beyond the
owner then comes from the ACL.

### Granting the reader

The grant that works is a **default POSIX ACL on the recordings root** that
gives the reader read on files and read + execute on directories, plus an
access ACL giving the reader execute on the root itself (and on every
directory above it). The default ACL is what gives the reader access to new
directories and files, and the masking keeps the ACL mask from being zeroed.
Set the default ACL's owning-group and other entries to nothing (`d:g::---`,
`d:o::---`).

A group grant on the root alone (a group-owned root with setgid) does **not**
work: the masking strips setgid, so new directories and files get Warpgate's
primary group, not the root's.

### Limits

- **Existing recordings are never opened up.** A recording made at `0700` /
  `0600` before the flag was on stays that way; the masking only removes bits.
  The deployment must grant read on existing recordings itself.
- **The default ACL must be on the root before the first recording** made with
  the flag on. Directories and files are given their ACL when they are created.
- **A root not owned by Warpgate's user is skipped**, even when Warpgate runs
  as root: its mode is left as it is, a warning naming the root, its owner's
  uid and Warpgate's uid is logged once per process, and recordings still
  start. The same applies when the root cannot be opened or chmodded (for
  example when it is a symlink, which is not followed): one warning per
  process, and recordings still start.
- **The session and recording directories and the recording files are
  Warpgate's own**, and fail closed: a symlink in their place, one owned by
  another user (even when Warpgate runs as root), or a failure to chmod one
  fails the recording start. Each recording file must be new: an existing file
  of that name fails the start too. Every recording gets a new name. Below the root, each directory and file is
  created and opened relative to the directory above it, never through a
  symlink, so nothing is created or chmodded through a symlink there, and the
  directory checked is the one written to.
- **The root and the directories above it are resolved by path.** The
  guarantee above holds for a root that only Warpgate's user (and root) can
  change, along with every directory above it; a root someone else can replace
  is outside it.
- **setuid, setgid and sticky are stripped** from the root, as from every
  directory the flag touches.
- **Group read comes only from the ACL's owning-group entry.** Under a default
  ACL a new file's group bits are the ACL mask, and `0640` keeps that at read.
  The mask bounds the named entries and the owning-group entry; it grants
  nothing itself. With the default ACL that grants the reader (`d:g::---`)
  only the named reader entry uses it, and nobody in Warpgate's group can read
  new recordings. Members of the file's group can read only where the default
  ACL's owning-group entry grants read. When a default ACL is set without a
  `g::` entry, `setfacl` fills one in from the root's own owning-group ACL
  entry (not from its mode's group bits, which are the mask once the root has
  an ACL), so set `d:g::---` explicitly. On a host with no ACL, the required
  umask leaves new recordings with no group bits; a directory or file that
  already had group read keeps it, for its owning group (normally Warpgate's
  primary group) only.
- **The result relies on the umask plus the ACL.** The flag only removes bits,
  so every access beyond the owner comes from the ACL (where a default ACL
  applies, the kernel uses it in place of the umask), and the umask, which
  `warpgate run` checks, keeps everything else closed.

## Upstream request errors in the log

When the HTTP proxy, a WebSocket proxy (target or cluster peer) or the
Kubernetes proxy logs a failed upstream request, the line carries no raw query
string, no userinfo and no upstream client URL. Query values are redacted. A
WebSocket upgrade refused through a target or cluster-peer proxy is logged by
its HTTP status only, never with the upstream's headers or body.

### Limits

- **A query key is logged percent-decoded** when, decoded, it looks like a
  parameter name (1 to 40 ASCII letters, digits, `_`, `.`, `-`, `[` or `]`)
  and its value, as sent, is neither empty nor starts with `=`. A credential
  sent in the key position of such a pair appears in the log.
- **A Kubernetes API server's refusal is passed on, not logged in full.** When
  the API server refuses a WebSocket upgrade through the Kubernetes proxy
  (exec, attach, port-forward or any other API path), the client gets its
  status and body; the log line carries the status only.
- **Debug logging carries content.** At debug level Warpgate logs more than
  this section describes, including: the Kubernetes API server's response
  headers, unredacted; the claims of an
  SSO sign-in (ID token and userinfo), and the groups read for it from
  Google; and full SSO return URLs, query included. A redirect the HTTP proxy
  rewrites is logged at debug level too, with its query values redacted.
  Everything above holds at info level and above.
- **Path segments are logged as written, except for a `name=value`.** Such a
  segment, also with the `=` percent-encoded, is logged as `name=redacted`, and
  whatever follows it in the path as `redacted`. The name is dropped too when it
  does not look like a parameter name. A value typed without a name stays in
  the log, so an application should keep credentials out of its paths.
  Warpgate's own routes carry only IDs there.
- **What follows `/secrets/` in a path is logged as `redacted`**, whatever it
  is: somebody may have typed a secret's value where its name belongs. The
  Kubernetes API (`/api/v1/`) is left out.

## Commands and statements in the log

No log line that Warpgate itself writes, at any level, holds a command's
arguments, the text of an SQL statement, an environment value or the data of a
session. There is no setting that logs them. What a line carries instead:

- **`command`:** the program's name, when the command's first word is exactly
  one of a fixed list of common programs (`PROGRAMS` in
  `warpgate-common/src/helpers/logging.rs`), alone or as an absolute path such
  as `/usr/bin/git`. Anything else is logged as `<withheld>`: a program that is
  not on the list, your own scripts included, a line that starts with an
  assignment (`NAME=value`), and a line typed after a history search (Ctrl-R).
  This holds for lines typed in a shell, SSH exec, `scp`, and the Kubernetes
  audit events `KubernetesExecStarted1` and `KubernetesDebugContainerCreated1`.
  The name of an SSH subsystem follows the same list.
- **`command_length`:** the length of the whole command in bytes.
- **`query`:** the keyword an SQL statement starts with, when it is one of a
  fixed list, otherwise `<withheld>`.
- **`query_length`:** the length of the whole statement in bytes. A prepared
  statement's name is logged as its length only, `query_name_length`.

A PostgreSQL error is logged with its severity and code only, also when it is
the answer to Warpgate's sign-in at the target. A MySQL error at that sign-in
is logged with its number and SQL state only. The full text of a command is in
the session's recording:

- **A command typed in a shell** is in the terminal recording as it was typed
  and shown.
- **The whole command of an SSH exec** is in its terminal recording: the first
  data item of `data.ndjson` is the command, with `"stream": "Input"` and
  `"command": true`. An earlier release plays such a recording as before and
  does not show the command.
- **A Kubernetes exec's whole command** is in its recording's metadata.
- **SQL statements are in no recording,** because MySQL and PostgreSQL sessions
  have none.

### Limits

- **A length is logged for every line typed.** At a prompt that echoes what is
  typed, a password entered there is such a line, so `command_length` gives its
  length. A prompt that echoes nothing logs nothing.
- **A password that is exactly a name on the list is logged,** when it is typed
  where a command is read.
- **Lines written by libraries are not covered,** at debug level or below, except
  those known to hold session data, which are never shown, whatever `RUST_LOG`
  asks for: the `TRACE` lines of `tungstenite`, `tokio_tungstenite` and the VNC
  client (`vnc`), and the `DEBUG` and `TRACE` lines of `sspi` and the `ironrdp`
  crates.
- **A command that is not recorded is nowhere in full:** with recording off, or
  for `scp` with `record_scp` off.

## Audit entries: refused targets, and who made a change

Entries with `target` set to `audit`, as `POST /@warpgate/admin/api/logs`
returns them. The fields below are in an entry's `values`, except
`related_users`, which is a field of the entry itself.

**`TargetAccessRefused1`** is written when a signed-in user asks for an
existing target that none of their roles gives them:

| Field | Value |
|---|---|
| `session_id` | the user session; absent for an HTTP request made with an API token, and for a Kubernetes request, whose session ends with the refusal (unless it joins one opened on another node) |
| `client_ip` | the client's address; absent when it is not known |
| `user_id`, `username` | who asked |
| `target_id`, `target_name` | the target |
| `protocol` | `HTTP`, `SSH`, `MySQL`, `PostgreSQL`, `Kubernetes`, `VNC` or `RDP` |
| `reason` | always `not authorized` |
| `attempts` | how many refusals the entry stands for |

- One page load is many requests, so each node counts them by user, target and
  protocol. The first refusal is written at once with `attempts` 1. Further ones
  within 10 minutes of it are only counted. If there were any, one more entry is
  written when the 10 minutes are over, with the number counted since the first
  as `attempts`, and the session and client address of the latest. The sum of
  `attempts` is the number of refusals; parallel requests of one `kubectl`
  command that wait for the same check count as one. The counts are in memory,
  so a restart may lose one that is not yet written. A node counts at most
  10,000 at a time; past that each refusal is written at once with `attempts` 1.
- A name or id that matches no target writes no entry, and neither does a
  visitor who is not signed in. What the client is told is the same as before
  this entry existed.
- A ticket is for one target, so a ticket session writes none. Nor does asking
  for a ticket to a target the user may not use, or a target asked for over
  HTTP on a host that does not serve it, such as an SSH target.

**`actor_user_id`** is the id of the user who made a change, in every entry
about a change to users, credentials, roles, admin roles, tickets, a user's
LDAP link, a target's roles or any other resource, and in those about
releasing a resource from its provider, exporting resources and provider
syncs. An entry from a sync has it only if an admin requested that sync.
`related_users` still holds the same id beside the others.

**`actor_username`** is that user's name, beside `actor_user_id` in the entries
about users, credentials, roles, admin roles, tickets, LDAP links, a target's
roles and other resources. It is absent from a sync's entries and from those
about releasing a resource, exporting resources and provider syncs.

A change made with the admin token has neither field, as the token is no
account. `related_users` holds the all-zero id for it.

## Sessions whose recording fails: `--recordings-refuse-unrecorded-sessions`

A recording fails when it cannot start (for example, with
`--recordings-keep-group-read`, a recording directory that cannot be secured)
or when a write fails after a good start (for example, a full disk). Every
failure, in every protocol, is logged at error level with one line whose
message is exactly

    Session recording failed

with these fields:

- `protocol`: `ssh`, `kubernetes`, `web-ssh`, `web-desktop`, `rdp` or `vnc`
- `user`, `target`: who the session belongs to and where it goes
- `target_session`: the target session's id
- `stage`: `start` (it could not be created) or `write` (a write failed:
  mid-session, or the first write at start described below). A disk that
  takes a new file but not its writes is logged as `write`, so an alert on
  `stage=start` alone misses it
- `cause`: the underlying error
- `required`: whether `--recordings-refuse-unrecorded-sessions` is on
- `total`: how many recordings have failed since Warpgate started

A recording that fails mid-session is logged once, at its first failed write;
it then stops. With S3 or Azure storage, a part that cannot be pushed is such a
failure, logged when the push fails: with the option below on, the recording
stops and its session is closed; with it off, the local scratch copy goes on
being written and is kept, since the upload can no longer be completed. `total` is the same counter for both stages, so an alert can
match the message alone. The text is pinned by a test
(`warpgate_core::recordings::log_text`); a change to it needs every alert that
matches it changed too. Writers closing because Warpgate is shutting down are
not failures and are not logged; a write that really fails while Warpgate
drains its recordings at shutdown is.

With `--recordings-refuse-unrecorded-sessions true` (off by default, so a full
disk cannot lock operators out of a host), a session whose recording cannot
start is refused rather than continuing unrecorded:

- **SSH:** the client is shown `session refused: its recording could not be
  started` and the connection is closed. This covers shell and exec channels
  and recorded port forwards. The recording is started before the shell,
  command or forward reaches the target, so a refused session sends none of
  them. A direct port forward opened before its target session exists
  (while an approval is pending) is held unanswered, with the option on or
  off, until the session is approved, then recorded and opened like any other
  forward; nothing of it reaches the target before then.
- **Kubernetes:** the API request is answered with that error (HTTP 503) and
  is not forwarded; an exec or attach stream fails before it is opened. The
  API requests of a session share one recording. Each request's own record is
  written and waited for before the request is forwarded (below), so a disk
  that takes a new file but not its writes refuses the request too. A
  WebSocket upgrade has no such record, and only an exec
  or attach stream has a recording. So, while recording is switched on, any
  other upgrade (a pod, service or node `proxy` path, for one) is answered
  with that error (HTTP 503) and does not reach the cluster, and the proxy
  logs `Refusing a Kubernetes stream that has no recording`. The one
  exception is port-forward, which is never recorded and is not refused
  (below).
- **Web SSH client:** the shell is not opened on the target; the viewer gets
  the error and the session ends.
- **Web desktop client:** the session ends with the error, before
  Warpgate connects to the desktop.
- **Native RDP and VNC:** the connection is closed.

With the option on, every session also waits for its recording's first write
at start, before anything of it reaches the target: an empty line in the
recording's index (readers
skip it), an SSH forward connection's setup record, or a Kubernetes API
request's own record, is written and flushed. This covers SSH
channels and forwards, Kubernetes API requests and exec and attach streams,
the web SSH and web desktop clients, and native RDP and VNC. So a disk that
takes a new file but not its writes stops the session at start too. That
failure is a failed write: it is logged with `stage=write`, and what the
client sees depends on the protocol:

- **SSH and the web SSH client:** the session is closed as for a failure
  mid-session (below): the client is shown `session closed: its recording
  failed`, and nothing of the channel or forward reaches the target.
- **Kubernetes API requests:** the request is refused with HTTP 503 and
  `session closed: its recording failed`, and never reaches the cluster.
- **Kubernetes exec and attach streams, the web desktop client, native RDP
  and VNC:** the session is refused exactly as when its recording cannot
  start (above): the error is `session refused: its recording could not be
  started` (HTTP 503 for a Kubernetes stream), and native RDP and VNC close
  the connection.

The flush hands the write to the operating system; it does not wait for it to
reach the disk (see the limits below). With S3 or Azure storage this write
reaches the local scratch copy only; the store itself is reached later (see
below).

With the option on, SSH also drops client data it has no recording for,
rather than forward it: data on a session channel before the channel's shell,
exec or subsystem request (the target's channel is already open by then, and
some SSH servers hand such data to the command's stdin; OpenSSH's server
discards it; a request Warpgate refuses, such as an exec whose command is not
UTF-8, does not count), and extended data the client sends on any channel, which is
never recorded (OpenSSH's server discards that too).

With the option on (and recording on), SSH refuses X11 forwarding and agent
forwarding, which are never recorded: the client's request is not passed to
the target and is answered with a failure (OpenSSH's client goes on without
the forwarding), and an X11 or agent channel the target opens is closed
before it reaches the client.

With the option on (and recording on), SSH refuses every subsystem request
on a session channel, SFTP and any other, since a subsystem is never
recorded: the request is not passed to the target and is answered with a
failure (OpenSSH's `sftp` client reports `subsystem request failed on
channel 0` and exits), and Warpgate logs `Refusing a subsystem request:
recording is required and a subsystem cannot be recorded` with the
subsystem's name. This holds while an approval gate holds the session too:
the request is refused when it is made, not kept for after the approval. The
session itself stays open. `scp` in its SFTP mode (OpenSSH 9.0 and later by
default) is such a request; `scp -O` is an exec and is recorded as one.

With the option on, a Kubernetes exec or attach stream that has a recording
goes on only in a form the recording can hold: one of the `channel.k8s.io`
subprotocols (`channel.k8s.io` and `v2.` to `v5.channel.k8s.io`, or
`base64.channel.k8s.io` and `v4.base64.channel.k8s.io`). A frame is read the
same way whether it is a text or a binary websocket frame, as the cluster does.
Of the subprotocols the client asks for, Warpgate asks the
cluster only for these, so the cluster is not asked for a stream the
recording cannot hold. A
client that names none of them is refused before the stream reaches the
cluster (HTTP 503, `session refused: its recording could not be started`),
and the proxy logs `Refusing a Kubernetes stream: the client offers no
subprotocol that can be recorded`. If the cluster answers with a subprotocol
it was not asked for, or with none, the stream fails as it opens, before any
frame passes; the cluster has accepted the stream by then, so an exec's
command (which is in the recording's metadata) may have started, with no input.
The stream is closed at the first frame from either side that the recording
cannot hold, before that frame is passed on, and the proxy
logs `Closing the Kubernetes stream: a frame cannot be recorded` with the
reason. Such a frame is:

- on a base64 subprotocol, one that is not base64. Line breaks in it and
  leftover bits at its end are allowed, since the cluster allows them;
- one on a channel other than 0 to 4;
- one on a channel that belongs to the other side: 1 to 3 from the client, 0 or
  4 from the cluster;
- a terminal size (channel 4) that cannot be read.

Channel 3, on which the cluster says how the command ended, is recorded with
the error output, so a replay shows it as the last line. Ping, pong, close and
empty frames, and the `v5.channel.k8s.io` message that ends a channel's input,
carry no stream data and pass. With the option off, what the client sends on
channels 1 to 3 passes and is recorded as its input (`"stream": "Input"`), never
as output; a replay does not show input, so Warpgate also logs `A frame the
client sent on an output channel of a Kubernetes stream is recorded as its input`.

With the option on, a recording that fails mid-session closes the session
too: in SSH (the client is shown `session closed: its recording failed`), the
web SSH client, Kubernetes exec and attach streams, native RDP and VNC, and
the web desktop client. In SSH and the web SSH client, nothing more passes
once the session is closed for its recording. A Kubernetes API request is
recorded twice in its `data.ndjson`: a line with the request and no response
(`response_status` and `response_body` are `null`) before the request is
sent, and a line with the request and its response afterwards; a request
with the first line only was not answered, and may not have reached the
cluster. Once such a request has ended, the recording's index and its page in
the admin UI list it too, without a status (`response_status` is `null` in
`index.ndjson`, `No answer` on the page). Both bodies are base64; in a recording made by an
earlier release `response_body` is a list of byte values instead. With the option on,
the first line is waited for before the request is sent, and if that write
fails the request is refused (HTTP 503, `session closed: its recording
failed`) and never reaches the cluster. A Kubernetes API request that
has already been sent to the cluster still gets its response, since failing
it would hide whether it was applied; but its write is waited for, and once a
write of a Kubernetes session's recording has failed, every later API request
of that session on the same node is refused (HTTP 503, `session closed: its
recording failed`) without being forwarded. Each node makes its own recording
of the session, so its requests on the other nodes go on while theirs can be
written. In native RDP, with the option on, a
recording that falls behind the session (its queue of 256 frames is full) is
a failure too, and closes the session before that frame reaches the viewer.

The close is not instant. Writes go through a queue of 1024 items per
recording file, and the disk write happens behind it. At start this is
checked: the first write is waited for, as above, but only until the
operating system has taken it, not until it is on disk. A filesystem that
reports a lack of space only when it writes its cache back (some network
filesystems, or a thin-provisioned volume) passes that
check, and its failure surfaces at a later write, as a failure mid-session.
After that, a failure mid-session is still found only at the session's next
write after it; what the session sent or showed in between was passed on and
may not be on disk.
A Kubernetes exec or attach stream passes each frame on once it is in a queue
of 1000 frames and 16 MiB in front of its recorder, so the stream can be up to
that far ahead of the recorder when a write fails. A single frame larger than
16 MiB waits there alone, at its full size. With remote storage, the upload
is pushed in parts (5 MiB on S3, 4 MiB on Azure) and completed when the
recording ends, so a push
failure is only seen at a part push or at that final push. A failure at the
final push comes after the recording's last write: it is logged and counted,
and the recording's local scratch copy is kept. The Kubernetes API is a known
limit here: a
session's API recording is often smaller than one part, so nothing of it may
reach the remote storage until that final push, after the session's last
response, and a storage failure is only seen then. It is logged and counted
and the scratch copy is kept, but no request is refused for it. In native RDP,
frames already queued for the viewer still reach it: up to 16 in the queue
into Warpgate's viewer-facing RDP server and up to 256 display updates in the
queue behind it, inside that server. The target connection is cut off at
once, even if the viewer has stopped reading; such a viewer's own connection
is closed after at most 10 seconds. In the desktop
protocols, only what is written to the recording can show a failure: pixel
updates are written at most 30 times a second, and the desktop's clipboard
text and cursor shapes, keyboard input that is not recorded (keyboard
recording off, or the logon screen showing), and text pasted at the logon
screen, are not written, so they pass
until the next write fails. In SSH a forward's connection writes its first
record (its setup record) before the forward opens, so a forward recorder
that has already failed is caught before the forward reaches the target; and
since that record comes before the other side accepts the forward, a forward
that is then refused still leaves a setup record.

With the option off (the default), nothing is closed or refused: the failure
is still logged with the line above and counted, and the session continues
unrecorded. Whether a host turns it on is for the host's owner: it
trades access during an incident for the audit trail.

What the option does not cover:

- **Recording switched off** in the settings is not a failure and refuses
  nothing. Nor does repointing the recordings root through the admin
  settings (ConfigEdit): a session whose recording starts under the new root
  is recorded there, and nothing is refused. A Kubernetes session reads the
  setting for its API requests at most every 5 seconds, so for up to 5
  seconds after recording is switched on its new requests can still pass
  unrecorded. A Kubernetes stream that is open by then (`exec`, `attach`)
  stays unrecorded until it ends.
- **What is never recorded**, so never refused for want of a recording:
  `scp` with `record_scp` off while the option is off (only the remote end of
  a transfer, `scp -t` or `scp -f` with nothing a shell could expand into a
  second command; any other exec whose command starts with `scp `, for
  example `scp -V; exec sh`, is recorded; with the option on and recording
  switched on, the option overrides `record_scp`: the `scp` exec is recorded like any
  other exec, and Warpgate logs one warning saying so), SSH
  extended data sent from the client to the target, the environment
  variables, terminal type and signals an SSH client sends (passed on with the
  option on too), Kubernetes port-forward,
  Kubernetes exec and attach frames that the recording cannot hold (above),
  with the option off (with it on they close the stream; with it off Warpgate
  logs `A frame of a Kubernetes stream is not in its recording` with the
  reason and the count so far, for the 1st, 2nd, 4th, 8th such frame and so on,
  and the total when the stream ends), exec and attach streams on a
  subprotocol other than the `channel.k8s.io` ones above, whose frames may be
  recorded wrongly or not at all with the option off (with it on they are not
  opened, above), every other Kubernetes WebSocket upgrade
  with the option off (with it on it is refused, above),
  the bodies of streamed Kubernetes API responses to reads (`watch`, `logs -f`
  and other chunked responses) and of any Kubernetes API response over 3 MiB,
  to a write too (the request and its response are recorded, with an empty
  response body), native RDP frames dropped from the recording
  when its queue is full with the option off (no failure line is logged for
  them), and MySQL, PostgreSQL and HTTP targets. SSH subsystems (SFTP and
  every other), X11 and agent forwarding are never recorded either; with
  the option on they are refused (above), and with it off they pass
  unrecorded.
- **Connecting before the recording starts.** With the option on, Warpgate
  may connect and authenticate to the target before a recording exists: for
  a `tcpip-forward` or `streamlocal-forward` request, and for a web SSH
  client session, which connects when the session
  is created. For a shell, an exec and a direct port forward the recording
  starts first, so a session refused for it is not dialled. The admin
  interface's SSH host key check opens no session and has no recording: it
  signs in to the target's jump hosts, reads the target's host key and stops
  before signing in to the target. No shell, command or forward reaches the
  target before its recording has started. Input follows the same rule: while
  an SSH session waits for an approval gate, a shell or exec request on a session channel
  has its recording started only once the gate is approved, and what the
  client sends on that channel during the wait is held (up to 64 KiB, after
  which the client waits to send more), whether or not
  recording is required. Once the recording has started it is written to the
  recording and passed to the target, in the order it was sent. With the
  option on, if the recording fails to start, none of it is passed to the
  target and the target is not dialled. A channel closed during the wait
  passes none of its held input, and its queued shell or exec request does
  not run.

## Data waiting in Warpgate, and how much of it one user may have

What an SSH client sends faster than its target takes it waits in Warpgate, and
the client is held back per channel: a slow target never holds up the
connection's other channels. When a client does not read, its target is held
back in the same way, and no output is dropped. But output is sent to a client
in one line for the whole connection: a channel the client does not read holds
up the output of its other channels until the client reads it or closes it.

When a target sends output and ends the connection, the client still gets all
of that output, then the exit status, and only then the disconnect, however
slowly it reads. Output is passed on in pieces of up to 32 KiB, and a client that
takes less than one piece in 60 seconds is disconnected.

- **After a client closes a channel**, the target still gets the input sent before
  that, however long it takes, and then the close. Once the target has asked for
  no more of it for 60 seconds, the rest is dropped and the channel is closed there
  too, so a program that never reads its input does not go on. Warpgate logs one
  warning for that channel. A target that reads very slowly and asks for more only
  in large steps can look the same.
- **Per channel:** up to 64 KiB to begin with. It grows to up to 2 MiB while
  the target takes the input, so a large upload is not slowed down.
- **Per connection:** 34 MiB in all, over every channel (at most 128), with the
  requests that wait for a target. A connection with many busy channels gives
  each a smaller part, never less than 64 KiB. No channel is closed for sending
  what its window allows, with one exception: while a target takes nothing, input
  that keeps switching between plain and extended data counts as a request for
  each switch, and once there is no room for requests the channel is closed.
- **Requests** (environment variables, window sizes and the like) that wait for
  a target are refused past 512 KiB on a channel, or 2 MiB on a connection. They
  count until they are written to the target. A command counts twice, for its
  recording, so one of up to about 255 KiB can be run.
- **Names:** a forwarded connection to a host name of more than 255 bytes, or to a
  socket path of more than 4,096, is refused, and so is a terminal type of more
  than 256 bytes. A login name (the user's and the target's) may have 1,024.
- **The target menu**, shown to a user who names no target when
  `ssh.default_target` is not set: one per connection,
  in all its terminals, about 2.9 MiB. It draws at most 240 by 80 characters of
  a larger terminal, and ends with the last terminal that shows it.
- **Output, per channel and connection:** up to 64 KiB per channel to begin
  with, growing to up to 2 MiB while the client reads, and up to 16 MiB of such
  growth over a connection's channels.
- **Remote forwards** (`ssh -R`) that wait for the target to be connected or to
  answer: 128 on a connection, with names of up to 512 bytes. Past that a
  request is refused, so the client reports that the forward failed.
- **Channels the target opens** (remote forwards, X11, agent) that wait for the
  client's answer: their addresses and paths may take 64 KiB on a connection,
  each open counted as at least 512 bytes. An address may have 255 bytes, a
  socket path 4,096. A channel past any of these is refused, as is every channel
  a jump host opens.
- **Packet size:** a channel whose other end, the client's or the target's, takes
  packets of less than 1,024 bytes only (its maximum packet size) is refused.
  Common SSH clients and servers take 16 KiB or more.
- **Terminals:** the commands typed in a terminal are read from a copy of its
  screen, and a terminal that is recorded has a second copy, for its recording.
  This holds for SSH clients and for SSH in the browser. A recorded Kubernetes
  exec or attach that asks for a terminal has the copy for its recording only;
  one without a terminal has none. Each copy counts for the
  user at its size. By calculation that is about 0.12 MiB for 80 columns by 24
  rows, 1.1 MiB for 250 by 70, 16 MiB for the largest, and up to twice that once
  a program inserts characters into its lines. A terminal that gets wider takes
  at least twice the columns it had. One in Kubernetes starts at 80 columns, so
  with 81 to 159 it counts as one of 160. A copy has at most 1,024 columns
  and 256 rows, and a recording shows no more of a larger terminal.
- **How a program ended:** one exit status or signal and one end of output are
  passed on per channel. A signal's name is cut to 64 bytes, its message to 256
  and its language tag to 32.
- **Per user:** 256 MiB for all of a user's SSH connections together, input and
  output, and for the copies of the screens of the user's terminals in the
  browser and in Kubernetes. Those terminals therefore use up room for the user's
  SSH connections, and the other way round. **The limit counts per gateway node**: a user connected to two nodes
  has it on each. Connections made with a ticket count for the user the ticket
  was issued for, and those with one ticket may take at most a quarter of what
  that user may have.

What a user at the limit sees:

- Connections and channels that are open go on. Their windows stay at, or go
  back towards, 64 KiB each way, so large transfers are slower.
- A new channel (a shell, a command, a forwarded connection) is refused, by the
  client's side or the target's, with SSH's "resource shortage". The connection
  stays open. Warpgate logs one warning, `Refusing new SSH channels`, with the
  user's name and the limit; the next one comes only after a good part of the
  memory was given back and the limit is reached again.
- A new connection for which there is no room is closed right after sign-in, with
  the message "too many connections". It is logged with the same warning. A
  ticket keeps its use.
- A connection for whose target menu there is no room shows "Too many
  connections" and is closed. It is logged with the same warning.
- A terminal for whose screen there is no room, when it starts or when it grows,
  works as usual, but the commands typed in it are no longer detected, so they
  are missing from the log. Warpgate logs one warning for that terminal,
  `Commands are not detected in this terminal from now on`.
- If there is no room for the copy of the screen that its recording uses, the
  recording goes on and holds everything, but without snapshots of the screen from
  then on, so jumping to a point in it takes longer. Warpgate logs one warning for
  that recording, `The recording of this terminal goes on without snapshots`.
- A terminal in the browser or in Kubernetes is never refused for this limit. It
  loses its copies of the screen as above, with the same warnings: one for the
  commands, which Kubernetes does not have, and one for the recording.
- The same two things happen, with the same warnings, to a terminal whose output
  takes too much work to follow, or on which the terminal emulator fails. That is
  not a matter of the user's limit. The session and its recording go on.
- Other users are not affected.
- Room comes back as channels and connections end. Input that was sent to a
  target before its channel was closed counts until the target has taken it, or
  it is given up as above, or the connection ends.

Each connection sets aside about 1.5 MiB, each channel about 0.24 MiB and each
jump host about 1.6 MiB, so one user can have about 145 connections with a
channel each on one node, and fewer with terminals or while large transfers run.
A connection that sends a request of more than 32 KiB (a very long command, say)
sets aside four times what it is longer, for as long as it lasts.

With nothing else open, there is room for both copies of the screen of 7 recorded
terminals of the largest size in the browser, or for the one copy of 15 in
Kubernetes; with one ticket, of 1 or 3. These numbers, too, are calculated from
the sizes above.

Not counted:

- A session recording that waits for a slow disk: up to 16 MiB for each recorded
  channel, the copies of its screen included, and then the session waits too. A
  single piece larger than that waits alone. A copy of the screen is made when
  the terminal's size changed, not when the same size is sent again, and at most
  once a second.
- What an administrator who watches a recording live has not received yet: up to
  the last 1,024 pieces of it and 16 MiB, once for all who watch it. A single
  piece larger than that is kept alone. Who falls further behind is sent the rest
  from the recording's file.
- SSH sessions in the browser, except for the copies of their terminals' screens.
  They have the limits per channel and connection only, and each keeps its last
  2,048 pieces of output for a page that reconnects, up to about 64 MiB by
  calculation. A user can have 100 of them.
- Kubernetes requests and streams, except for the copies of the screens of
  recorded terminals.

### Desktops (RDP and VNC)

These limits hold for each connection:

- **Images and clipboard texts from the target: 64 MiB**, over all queues on
  their way to the viewer. When that is full, Warpgate takes nothing more from the
  target until the viewer has caught up. An image larger than that waits alone.
- **Clipboard texts from the viewer: 32 MiB** on their way to the target, in the
  browser and in a native RDP client. A text that no longer fits is dropped. From
  a native VNC client a single text is limited to 8 KiB instead.
- **Input from a native RDP client: 4,096 events.** Input beyond that is
  dropped; while the user is still signing in, the sign-in is refused instead.
- **The desktop's size, RDP: 64 MiB at 4 bytes per pixel** (8192x2048, say), and
  8,192 pixels per edge. **VNC: 8,294,400 pixels** (3840x2160, say), and 8,192 per
  edge. A target that announces a larger one is disconnected.
- **What an RDP target sends as one message.** A target that goes over one of
  these is disconnected:
  - 64 MiB on a static channel. A clipboard text arrives as one message, at two
    bytes for most characters. Of a text over 10 MiB in that form the first 10 MiB
    are passed on.
  - 1 MiB on a dynamic channel, or 65 MiB if the target's `compression` is
    `graphics_pipeline`.
  - 65 MiB in a fast-path update sent in fragments, or 1 MiB if it is a pointer.
- **What an RDP target draws with `graphics_pipeline`.** A target that goes over one
  of these is disconnected:
  - 65 MiB in one graphics message, also after decompression, and 65,536 commands.
  - 64 MiB at 4 bytes per pixel for the area of one bitmap.
  - 268,435,456 pixels drawn, copied or cleared by one message, counted as often as
    they are. That is 32 full frames of 3840x2160. Sorting the regions of a RemoteFX
    update and empty rectangles count too.
  - 16,384 pixels for each edge of a surface.
  - 2,097,152 band columns and subcodec regions together in one ClearCodec bitmap,
    and 16,777,216 runs in one of its layers or regions.
  - 8,192 RemoteFX Progressive tiles of 64x64 pixels kept for all surfaces together,
    twice what the largest desktop has. A surface counts at the largest width and
    the largest height it has had.
  - 8,192 tiles painted by one RemoteFX Progressive update, and 65,536 blocks and
    tiles in it.
  - 1,048,576 changed regions waiting to be painted.
- **The pointers an RDP target stores for later use: 32 MiB and 1,024 pointers.** A
  target that stores more is disconnected.
- **RDP clipboard answers: one text at a time**, in each direction. A request for
  the text while the previous copy still waits to be sent gets an error.
- **What a native RDP client sends while it connects or changes size: 24 MiB.** A
  client that sends more is disconnected.

The 64 MiB count an image from the moment it is queued. Before that a VNC
connection can hold up to four decoded images, about 133 MB for the largest
desktop, and an RDP connection one image of up to 64 MiB.

An RDP connection to a target without `graphics_pipeline` keeps at most about
420 MiB, on top of what the queues above hold: the desktop's picture (64), the one
image (64), an unfinished message on each of the two static channels (2 x 64) and
on the one dynamic channel (1), an unfinished fast-path update (65), stored
pointers (32), channel data that arrives while the desktop changes size (24), and
the clipboard's text in both directions and one answer (40). While a message is
decoded it can take more for a moment, up to about 160 MiB for the longest
clipboard text.

With `graphics_pipeline`, which is off by default, a connection keeps at most about
1,430 MiB: the 420, and messages of up to 65 MiB on two dynamic channels instead of
1 MiB on one (129), surfaces and cached bitmaps (256), RemoteFX Progressive tiles
(481), the last graphics command (65), and what the decompressors and the other
decoders keep (about 79). While an update is decoded it can take more for a moment,
up to about 460 MiB, so about 1,900 MiB in all. These figures are calculated from the
limits, not measured.

## Web targets need a hostname of their own

An HTTP target is served only on the hostname it is bound to
(`external_host`). An HTTP target with no `external_host` is not served at
all: opening it, by name (`?warpgate-target=`), from a session or with a
ticket, gets no page from the target.

- **What operators do on upgrade:** give every HTTP target a hostname of its
  own (a DNS name that points at Warpgate, covered by its TLS certificate) and
  set it as the target's `external_host` before taking the release.
- **The way back, for a deployment that cannot do that yet:** set
  `http.serve_unbound_http_targets: true` in the config file. Targets with no
  hostname are then served as before, on Warpgate's own host, and Warpgate
  logs a warning at every start and shows it in the admin UI. The setting is
  read from the config file only; the admin API and UI cannot change it. It is
  meant to be turned off again once every web target has a hostname.
- The default is `false`. Bound targets behave the same either way.

## Warpgate's own routes on hosts under `external_host`

Every `/@warpgate` and `/_warpgate` route except `/api/health` answers 404 on
a host under `external_host` that is none of
`external_host`, `http.external_host` (the control-plane host) or a host bound
to a target (its name in any letter case, its port included). That covers the admin API with a token, the statement keys, the
shell and the login. Management routes are served only on the external host,
the control-plane host and bound hosts (which serve the narrower set above).
A well-formed host outside `external_host` (an IP address, `localhost`, a bare
name, another domain) is not affected, and nothing is refused when no
`external_host` is set. With `external_host` set, a request with no usable
Host, or with a Host that is not a plain `host[:port]` (an empty label, for
example), is refused with 404 wherever it claims to be, since it cannot be
placed outside `external_host`. A cluster peer's forwarded request is not
refused.

An app's name under `http.app_domain` is the exception, see "App names that
do not show whether an app exists": there two routes of the sign-in and
sign-out answer, and `/api/health` answers 404 too.

With `http.serve_unbound_http_targets: true`, an unbound target on such a
subdomain is served there, but it cannot be signed into there: the sign-in
routes answer 404 on that host.

What an unauthenticated request on such a host gets depends on how it is made:

- A page navigation (GET) is redirected to
  `https://<control-plane>/@warpgate#/login`, with no `next`. The address is
  built from `http.external_host` (or `external_host`), never from the
  request's Host.
- A POST gets the relative redirect, `/@warpgate#/login?next=...`, which
  answers 404 there.
- A fetch or XHR gets 401.

The session cookie is host-only (a `__Host-` cookie) and never reaches the
unbound host, so after signing in the user lands on the control plane, not
back on the unbound host. Anyone who needs to be signed in on such a host
needs it bound to a target.

A deployment whose cove web UI is served on a host under `external_host` that
is not cove's registered (bound) target, with `warpgate_public_url` unset,
sends a sign-in there to the control plane's login page, and the user does not
come back to the cove web UI. Bind that host to the target or set
`warpgate_public_url`.

"Under" means `external_host` itself or a subdomain of it, on whole DNS
labels (`session_cookie_base_host`); nothing is derived from a parent domain.

### A page of your own for unknown hosts

`http.unknown_host_url` names a page a browser goes to instead when it opens
an unbound host as above: one that is under `external_host`, is not one of
Warpgate's own hosts, and has no target bound to it. It is not set by
default, and then every answer is as described above. With
`http.unknown_host_url: https://www.example.com/unknown-address`:

- **A page navigation (GET)**, whatever its path, gets a 303 with
  `Cache-Control: no-store` to
  `https://www.example.com/unknown-address?host=<the host asked for>`. The
  host is percent-encoded, with its port if the request named one. Nothing
  else of the request is passed on: not the path, the query or a user name.
- **The routes under `/@warpgate` and `/_warpgate`** are redirected in the
  same way, `/api/health` included, but only for a page navigation: a probe
  that does not accept HTML gets its answer as before.
- **A session cookie or a ticket changes nothing.** The redirect comes before
  either is read: no session is started and no use of a ticket is spent.
- **Everything else is answered as before:** other methods, a fetch or XHR, a
  websocket, a Host that is not a DNS name with an optional port, a host
  outside `external_host`, and a cluster peer's forwarded request.
- **Never redirected:** `external_host`, `http.external_host` and the host of
  `http.unknown_host_url` itself (in any letter case, at any port), a host
  bound to a target, whether or not the visitor may use it, and an app's name
  under `http.app_domain`.
- **With `http.serve_unbound_http_targets: true`,** a target with no hostname
  can no longer be opened by a page navigation on such a host, only on
  Warpgate's own host.

The value must be an absolute `http` or `https` URL with a host and without a
user name, password, query or fragment. Any other value stops Warpgate from
starting and fails `warpgate check`; a changed config file with one is
refused, and the running config stays. Without `external_host` the setting has
no effect. A release that does not know it ignores it and logs a warning.

## App names that do not show whether an app exists

`http.app_domain` names the domain web apps get their hostnames under, one
label each: with `apps.example.com`, `shop.apps.example.com` is an app's
name. It is empty by default, and then nothing in this section applies. A
value that is not a domain name stops Warpgate from starting; it is never
taken for "not set". A release that does not know the setting ignores it and
logs a warning.

When it is set, a name no target is bound to (an unknown name) is answered
exactly as a target the visitor may not use (a private app): the same status,
headers and body at every step, signed out or signed in, with
`sso_auto_redirect` on or off.

- **A browser** is sent through the sign-in handoff, and after the sign-in
  gets a 404 page on the control-plane host, "You can't open this page". It
  names the signed-in user and asks to check the address or to ask the person
  who sent it. It does not say which of the two it was, nor the address, the
  target or its owner. The page loads nothing.
- **Anything else** gets a 401 without a body.
- **The page asked for** is in no later address: the redirect carries the
  handoff's challenge only. For an unknown name it is not stored either, so
  nothing ever leads back to it.
- **Warpgate's own routes** (`/@warpgate`, `/_warpgate`): the handoff's begin
  and redeem routes and `POST /api/auth/logout` answer, without a session or
  target behind them on an unknown name; everything else is a 404, the
  liveness route `/api/health` and the assets included. Probes use the
  control-plane host, an IP address or a bare name, where the liveness route
  answers as ever.
- **The sign-out of the whole sign-in** (`POST /api/auth/sign-out`, see
  "Signing out everywhere") is a 404 on an unknown name, and on a private app's
  host without a session for it, whatever the app's options.
- **On a private app's host, without a session for it**, the assets are a 404
  too, and a sign-out answers 201 and ends nothing. With a session both work
  as described in "What a target's page can do on its own host". No page
  Warpgate shows before that session loads an asset.
- **A visitor whose access ends**, or whose app is deleted, while they hold a
  session on its host goes the same way to the same page.
- **Two targets bound to one hostname**, a set-up mistake, are answered as an
  unknown name. The refusal is in the log.
- **An unbound target** (`http.serve_unbound_http_targets`) is not served on
  an app's name.

A name counts when it is exactly one label (letters, digits and inner
hyphens, at most 63) under `http.app_domain`, at any port, and is not one of
Warpgate's own hosts. Every other name is answered as before.

Public targets (`public: true` without `require_approval`) are left out: they
open for everyone, so anyone can see that they exist.

Opened unknown names are logged once a minute at most, with a count and one
name, shortened. The request log keeps its line for every request, on these
hosts as on any other.

What still shows:

- A deployment that publishes a DNS record or a certificate for each VM shows
  its names there, whatever Warpgate answers. Use a wildcard for both.
- Waiting sign-ins for unknown names have a small store of their own (2,000),
  so that they never take the room of real ones; when it is full the oldest
  is dropped. A signed-in visitor who floods it from about ten addresses can
  push out one of their own and then reads "Signing in took too long" where a
  private app would still show the page.
- After the sign-in a private app takes slightly more work to refuse. Before
  it the work is the same for both.

## A ticket session on a bound host

A ticket opened on a web target's own hostname (`?warpgate-ticket=`) holds a
session there, as long as the hostname is the one bound to that ticket's own
target.

- **What is admitted:** the session cookie check admits a ticket session on a
  host that is neither the base host nor a subdomain of it, only when the
  request's host, with its port, is the host bound to that ticket's target,
  resolved as the catchall resolves it. No other session is admitted by this:
  a control-plane sign-in is ignored on a bound host, a target-host session is
  checked by its own rule, and nothing about the base host, its subdomains or
  `localhost` changes. This holds for TLS deployments too.
- **Refused:** a ticket for one target on another target's host, on
  the base host's other names, or on a hostname that two targets are bound to
  at any ports; a target that cannot be looked up; a request with no host.
  The session is cleared in each case.
- **Known limit, local set-up:** cookies ignore ports. With the base host
  `127.0.0.1` and a target bound to `localhost:<p>`, another local listener on
  `localhost:<q>` is sent the same ticket session cookie by the browser. A
  hostname can be bound to one target only, so two targets cannot share it, but
  nothing separates Warpgate's listener from another program on the same
  hostname at a different port.

## Self-service tickets approved without a user become role access

A ticket is stored with an origin: `admin_issued`, `admin_approved` or
`role_access`. A `role_access` ticket works only while its user still has
access to the ticket's target through a role, and a session it started ends
when the role is removed.

- **What operators do on upgrade:** nothing is required. From
  v0.30.2-cove.50 the tickets are converted already; from an older release
  migration `m00104_ticket_origin` converts them. Check the live self-service
  tickets that were approved with the admin token, which records no resolving
  user, and tell their holders.
- **What changes for existing tickets:** a self-service ticket whose request
  has no resolving user becomes `role_access`. That is a ticket approved
  automatically, and also one approved with the admin token. A user without
  the role that grants the target can no longer use such a ticket: it is
  refused, and a session it holds ends. Every other self-service ticket
  becomes `admin_approved`, and an ordinary ticket becomes `admin_issued`;
  both work as before. Neither needs a role, except on a Kubernetes target that
  is sent the user's name (see "A ticket on a Kubernetes target that is sent the
  user's name").
- **New tickets:** an auto-approved request issues a `role_access` ticket; an
  admin's approval issues an `admin_approved` one. Approval with the admin
  token still issues `admin_approved`, so only tickets that exist at upgrade
  change this way.
- **Going back:** v0.30.2-cove.50 has the migration, so a rollback to it keeps
  every origin. A rollback to an older release reverts it (see "Rolling back
  to the previous release") and makes every non-`admin_issued` ticket
  self-service again. After such a rollback and a fresh upgrade, every ticket
  whose request has no resolving user, that is every ticket approved with the
  admin token whenever it was approved (before the rollback too), comes back
  as `role_access`.

## Answering and activating ticket requests

A ticket request that waits for an administrator is answered with
`POST /ticket-requests/{id}/approve` or `/deny` in the admin API
(`/@warpgate/admin/api`), with the permission to manage ticket requests. The user
then activates an approved one with `POST /@warpgate/api/ticket-requests/{id}/activate`.

- **Own requests.** An administrator cannot approve a waiting request of their
  own account, unless they also have the permission to edit targets. It is the
  same rule as for the approval of a session. One's own request that was answered
  already gets a 409 like any other. Anybody who manages ticket requests can
  deny their own. The admin token belongs to no account, so it approves every
  request.
  The rule is about requests only: whoever has the permission to create tickets
  can create one for themselves directly. That is intended.
- **The first answer stands.** A request that was approved or denied keeps that
  answer, also when two administrators answer at the same moment. The second is
  told what the first answer was.
- **Switching requests off counts for existing ones.** While self-service tickets
  are off (`ticket_self_service_enabled`), or requests are off for the target
  (`ticket_requests_disabled`), no request is approved and no approved request is
  activated. Denying still works. A request that was waiting or approved can be
  used again once requests are back on. Tickets already issued are not touched:
  delete them to end them.

| Status | When |
|---|---|
| 403 | approving one's own waiting request without the permission to edit targets: `you cannot approve your own request: it takes another administrator, or the permission to edit targets` |
| 403 | approving or activating while requests are off: `Self-service tickets are not enabled` or `Ticket requests are not allowed for this target` |
| 404 | approving or denying an unknown request; activating one that is not the user's own or not approved |
| 409 | approving or denying an answered request: `This request was already approved` or `This request was already denied`; activating a second time |

An answered request got a 404 before when it was approved or denied again. The
403 for one's own session named the permission `TargetsEdit` before.

## Approving an SSH login needs a recent sign-in

With `step_up_interval.ssh` set, an approval in the browser counts for a stale
key only when that browser session signed in with SSO within the interval. A
session whose SSO sign-in is older is asked to sign in again before it can
approve an SSH login: the approval page sends the browser through SSO once and
back to the same request, and the approve call answers 409 without recording
anything. This asks for every SSH request, also one whose key is still fresh.

A session that signed in with a password can approve, but its approval never
counts for a stale key. SSH then says so and ends the login.

The time of the last SSO sign-in belongs to the key itself. If a user's stored
key is replaced by another while a sign-in with the old one is under way, the new
key does not get that time: it needs an SSO sign-in of its own. While
`step_up_interval.ssh` is set, an open connection made with the old key is closed
at the next check, within about 10 seconds.

## A failed sign-in that cannot be counted

While login protection is on, each wrong password, one-time code and SSO answer is
counted in the database. When one cannot be written there, that sign-in ends, and no second
credential is tried on it:

- In the browser the answer is HTTP 500 (internal error) instead of "wrong
  password". It is the same for a username nobody has.
- SSH answers as it does for a wrong password. The one-time code screen of a
  remote desktop (RDP and VNC) closes.
- MySQL and PostgreSQL send the refusal a wrong password gets, then end the
  connection.
- The log has a warning, `Could not record a failed login`, with the username and
  the address.

## A step-up ends older target-host sessions

A browser gets a session on a target's own hostname through a one-time
handoff from the control-plane host; that session carries the time of the
SSO sign-in it was handed off from. When the same sign-in (user session)
completes a later SSO sign-in, a step-up, Warpgate records the later time for
every node to see, but only when the provider reports a later `auth_time` for
it. A re-sign-in the provider answers from its own session, with the same or
an older `auth_time`, records nothing and ends no target-host session.

- From then on, every target-host session still carrying an earlier sign-in
  is refused on its next request and deleted, so it never acts again. The
  browser starts a new handoff on that host, which carries the later sign-in.
- Only those target-host sessions end: the control-plane sign-in, its user
  session and target-host sessions already handed the later sign-in go on.
- A step-up Warpgate forces because the configured HTTP step-up interval
  has passed is different: it ends the control-plane sign-in itself, with its
  user session, every target-host session handed off from it, and the web
  terminals and desktops opened from it, before the browser signs in again. Nothing from the old sign-in acts again.
- A sign-in that never used SSO records nothing and ends nothing this way.

## What a target's page can do on its own host

A page a target serves on its own hostname shares that origin with the
browser's session there. Through that session the page can:

- Make requests to its own target on its own host as the signed-in user. The
  target receives `X-Warpgate-Username` (the user's name) and
  `X-Warpgate-Authentication-Type: user`. On a ticket session it receives type
  `ticket`, and the ticket's user only as "Who a target is told a ticket
  visitor is" says.
- Load Warpgate's gateway assets under `/@warpgate/assets/`. Under
  `http.app_domain` this needs that session, except on a public target (see
  "App names that do not show whether an app exists").
- Sign that host's browser session out (`POST /@warpgate/api/auth/logout`).
  That ends the session on this host only; the control-plane sign-in and the
  sessions on other target hosts go on.
- Sign the user out as a whole, only on a target with `sign_out_return` set
  (see "Signing out everywhere").
- Send the browser to the handoff's begin route
  (`/@warpgate/handoff/begin?next=<path>`), which starts a sign-in (see
  "Starting a sign-in from a target's host").
- Send the browser to the handoff's redeem route (`/@warpgate/handoff`). It
  signs a browser in, on this host only, with a token handed off for this
  host's target to that same browser.
- Register a service worker, which then sees every navigation on this host,
  Warpgate's own redirects through it included. Warpgate does not refuse one:
  apps depend on them. What such a worker, or a page that opened the sign-in
  in a window of its own, can read of a handoff is described in "Starting a
  sign-in from a target's host".

Every other route under `/@warpgate` and `/_warpgate` on that host answers
404, and the session counts nowhere else: not on the control-plane host and
not on another target's host. The target never receives a Warpgate cookie,
and a cookie it sets under a Warpgate cookie name never reaches the browser.

Except through that option, a target-host session never ends the control-plane
sign-in it was handed off from. Signing out, a sign-in started on that host (as
the same user or another, which gets a sign-in of its own) and its user being
deleted or no longer admitted from the request's address end that host's
browser session only. A ticket presented with it is ignored and keeps its uses,
whoever it was issued to. A handoff token refused on that host leaves the
session there as it is, with one exception: a token whose control-plane sign-in
has ended, or is not this user's HTTP sign-in, ends that host's browser
session. Either way, a refused token never leaves a session signed in on that
host.

On a plain-HTTP loopback listener (`http.plain_http_on_loopback`) a bound
target cannot be reached by a signed-in session: the handoff needs HTTPS (its
cookie is a `__Host-` cookie, which that listener neither reads nor sets), so
the browser never gets a session on the target's host there. This fails
closed: the target is not served as the signed-in user.

## Signing out everywhere

`POST /@warpgate/api/auth/sign-out` ends one whole sign-in: the browser's
session on the control plane, those handed off from it to targets' own hosts,
and what is still open under it on every node. The person's other sign-ins,
in another browser say, go on. By default it then sends the browser on to end
the sign-in at the SSO provider too. It takes an ordinary form post:

```html
<form method="post" action="/@warpgate/api/auth/sign-out">
  <button>Sign out</button>
</form>
```

| Field | Values | |
|---|---|---|
| `scope` | `all` (default), `gateway` | `gateway` leaves the sign-in at the provider alone |
| `target` | a target's name | on the control plane only: return to that target's return path, on the gateway's own host |

It answers `303` with a `Location`, never with the address in a body:

- to the provider's sign-out, with `scope=all`, when the login came through SSO
  and the provider has an address for it;
- otherwise to the return page. `?provider=kept` is added when the login came
  through SSO and the provider's sign-in was not ended, also when the provider
  could not be asked. The Warpgate sign-in has ended all the same;
- to the return page with `?ended=none` when this call ended nothing: the
  browser was not signed in on this host. A sign-in may still be open on the
  gateway's own host, such as a newer one that this host has not taken over.

A second press within 30 seconds, as in a double click, leads to the provider's
sign-out once more, because browsers follow only the last answer. Then the
gateway no longer has the ID token, so a provider that names its own address asks
the user to confirm. For those seconds the browser keeps its session cookie, which
opens nothing any more, and this node keeps a hash of it and the provider's name.

It answers `403` and ends nothing when the `Origin` header is missing, `null` or
any origin but the address's own, when the request is authorized by a ticket or
a token, and for `scope=gateway` when the provider's `disable_local_logout`
applies. On a target's own host a wrong `Origin`, a refused `scope=gateway` and a
login that could not be ended lead to the return page with `?ended=none` instead
(`303`). An unknown `scope` is a `400`. A `GET` signs nobody out.

When the stored session on the gateway's own host has expired before the one on
the target's (`cookie_max_age` shorter than `session_lifetime`), its ID token is
gone. A `sign_out_url` still works then; an address from the metadata does not,
and the answer is `?provider=kept`.

### On a target's own host: `sign_out_return`

The call works on the control plane, and on the own host (`external_host`) of
an HTTP target with `sign_out_return` in its options. That one field is the
switch and the return page: a path on the target's host, such as `/signed-out`.
It starts with a single `/` and holds no `\`, `?`, `#`, `%`, whitespace or
control character; the admin API and GitOps refuse any other. Unset, the
default, the route is a 404 there.

Set it only for a trusted application of the gateway's operator, never for a
target that shows people's own content: any page on that host can then sign the
user out.

The application's pages need this of their own headers:

- A `Referrer-Policy` other than `no-referrer`, with which browsers send
  `Origin: null`, and nobody is signed out. `same-origin` works.
- If the page with the form sets a `form-action` in its
  `Content-Security-Policy`, that must allow `'self'` and every origin the
  provider's sign-out passes through. Chromium and WebKit apply the rule to the
  redirect after a form too, and Chromium to each one that follows. A redirect
  they hold leaves the page as it was, although the login here has ended; the
  provider still knows the user, so the next page signs them in again. Where
  those origins are not known, use `form-action 'self' https:` on a small page
  that holds nothing but the form, and keep the other pages strict.
- On a target that is not public, `/signed-out` starts a new sign-in on the
  gateway's own host, so that origin has to be allowed as well.

Each request the gateway passes to such a target for a signed-in user carries
`x-warpgate-sign-out`, the scopes that work for this session:

| Value | |
|---|---|
| `all, gateway` | both |
| `gateway` | the login did not come through SSO, or its provider has no sign-out address |
| `all` | the provider's `disable_local_logout` rules `gateway` out |

There is no such header without `sign_out_return`, for a ticket or a token, and
for an anonymous visitor of a public target. A copy sent by the browser is
dropped. It is not part of the signed session statement. A session handed off
before the gateway knew the header says `gateway` until the next sign-in there.

The return page is served through the gateway like any other, so to a browser
that has just signed out it starts a new sign-in, unless the target serves it
without one (`public`).

### A provider without a sign-out address: `sign_out_url`

By default the provider's address comes from its metadata
(`end_session_endpoint`). It is sent the login's ID token (`id_token_hint`) and
the return page (`post_logout_redirect_uri`), so the provider must allow each
return page as a post-logout redirect address of Warpgate's client: the front
page `https://warpgate.example.com/`, and `https://app.example.com/signed-out`
for a target with that `sign_out_return`.

For a provider whose metadata names no address, set `sign_out_url` on the
provider. Authelia, for example:

```yaml
sso_providers:
  - name: authelia
    sign_out_url: https://auth.example.com/logout?rd=https://app.example.com/signed-out
    provider:
      type: custom
      issuer_url: https://auth.example.com
      # ...
```

The browser is sent to exactly that address. Nothing is added: no token, no user
name, no return address. A return address has to be part of the setting, in the
provider's own way, and allowed by the provider. The setting wins over the
metadata. It must be `https`, or `http` on a loopback address, without a user
name or password; any other value stops the start, and a reload with one keeps
the running settings.

### `POST /@warpgate/api/sso/logout`

It stays as it was, and answers `204` when the login has ended but the provider
has no sign-out address.

## Starting a sign-in from a target's host

A browser on a host bound to a web target signs in on the control-plane
host and is handed back. On a target that is not public this starts by
itself: a navigation without a session there is sent through the handoff.
A public target's pages are served without a sign-in, so nothing starts
one; a page that wants its visitor signed in sends the browser to

    GET /@warpgate/handoff/begin?next=<path>

on its own host, as a top-level navigation over HTTPS (a request that is
framed, that is, one whose `Sec-Fetch-Dest` is present and not `document`, is
refused; a browser that sends no `Sec-Fetch-Dest` is not).

- `next` is the page on this host to come back to. It is checked as the SSO
  `next` is (see "SSO failure"): a site-relative path, still one after
  decoding; its query may carry an encoded URL. Any other `next`, or none, answers 400.
- An optional top-level `login=password` asks for the login page's password
  form instead of single-provider auto-SSO: the route carries it to the
  control plane's handoff start, which puts it on the login page's address
  when it sends the browser there. Only a single `login` whose value is
  exactly `password` counts; any other value, a case variant, an empty value
  or a repeat is ignored, not refused. It only changes which form shows: it
  grants nothing and `next` is checked as above.
- The route starts the same handoff an unauthenticated navigation starts: it
  records the handoff, sets the `__Host-warpgate-handoff` cookie on this host
  (Secure, HttpOnly, SameSite=Lax) and sends the browser to the control
  plane's handoff start. It changes nothing else: no session is written or
  ended.
- The host the browser returns to is the target's configured
  `external_host`, never one taken from the request (`Host`,
  `X-Forwarded-Host` or any other header). Off a bound host the route answers
  404, except on an app's name (see "App names that do not show whether an
  app exists"), where it answers as on a private app's host.
- On the control plane a browser that is not signed in goes to the login
  page and comes back through the same handoff once it is. A user without
  access to the target is refused there, with a 404 page that does not say
  whether the target exists, and gets no session on the target's host. The
  handoff completes only in a browser that holds the nonce of the one that
  began it (the cookie above); it is single-use and lasts 120 seconds.
- The control plane's handoff start, too, takes a top-level navigation only:
  one whose `Sec-Fetch-Dest` is present and not `document` gets 403. A browser
  that sends no `Sec-Fetch-Dest` passes, and is protected by the key below.
- The start and the redeem answer with `Cross-Origin-Opener-Policy:
  same-origin`. A page that opens a sign-in in a popup loses its hold on that
  window: it cannot message it, and sees it as closed.
- A request that is not a navigation, is framed, or is not over HTTPS, gets 403.
  On a plain-HTTP loopback listener the handoff's routes answer 404.

The target's own pages can read the address a browser is sent back to with
its token, and can begin a handoff themselves, whose nonce they then know. So
the address holds only half of the token. The other half, the key, is in a
cookie the control plane sets when it sends the browser back:

- **The cookie** is `__Secure-warpgate-handoff-key-<hash>`: Secure, HttpOnly,
  SameSite=Lax, for 60 seconds, with the path `/@warpgate/handoff` and as its
  domain the narrowest one that the control-plane host and the target's host
  are both in. No script and no service worker can read it. No target receives
  it: Warpgate answers that path and everything below it itself, and takes the
  cookie out of every request it passes on. Each half counts once, and only
  with the other. Half a token without its key signs nobody in; the browser gets
  a 403 that says sign-in needs cookies.
- **Requirement: whoever runs a gateway must trust every web server below the
  name that the gateway and its apps share**, on any port. With the gateway at
  `gate.example.com` and an app at `shop.example.com`, that is every web server
  at `example.com` and below it; with the app at `shop.gate.example.com`, only
  those at `gate.example.com` and below it. A web server there that is not
  behind Warpgate is sent the cookie when a browser is led to that path on it,
  and together with a page of an app whoever runs it could take over a
  visitor's sign-in to that app. Where not every such server is trusted, put
  the apps below the gateway's own name and serve nothing else there.
- **The domain must be one a browser takes cookies for.** It is not when the
  two hosts share only a public suffix (`gate.co.uk` and `app.co.uk`, or two
  names under a dynamic DNS provider's domain): no sign-in on the target's
  host completes then, the browser gets a 403, and the log says `MissingKey`.
- **What operators do on upgrade:** look for targets whose host shares only a
  public suffix with the control-plane host. Sign-in on them worked in earlier
  releases and ends in a 403 with this one. Before taking the release, give each a
  host under the control-plane host's own name.
- **Hosts that share no domain** of two labels or more (`gate.example.com` and
  `app.example.net`, an IP address, `localhost`) have no such cookie, and the
  whole token is in the address. It is spent before the redeem answers, so a
  window or a frame shows no address with a token that still counts. A service worker of the target
  still sees it first, and can use it to sign in elsewhere as that visitor, on
  this target only. Bind a target whose pages are not trusted with that under
  a domain it shares with the control plane.

While nodes of a cluster run different releases, a sign-in started on one and
completed on another can be refused; opening the page again on nodes of one
release completes it.

## Public web targets (`public: true`)

A web target with `public: true` (and `require_approval: false`) is served
on its own hostname without a sign-in. Who the target is told it is serving:

- **An anonymous visitor** is served as `<public>`: an identity with the nil
  user id, which no credential produces. The target receives no
  `X-Warpgate-Username` and no `X-Warpgate-Authentication-Type` header. The
  visitor's browser session is not changed and no cookie is set.
- **A visitor with a session on this host from a handoff** (see "Starting a
  sign-in from a target's host") is served as that session's user.
- **A visitor signed in only on the control-plane host** is served as
  `<public>`: a control-plane session never names anyone on a target's host,
  even if it reaches it.
- **A visitor holding a ticket for this target** is served on the ticket's
  user's access (`X-Warpgate-Authentication-Type: ticket`). The target is told
  that user's name only as "Who a target is told a ticket visitor is" says. A
  ticket for another target names no one here.
- **An API token or the admin token** gets 401, and so does a token that is
  not accepted: tokens do not open web targets. A request that also carries
  a session or ticket naming its user (above) is served as that user.

The identity named to a public target is only ever the one Warpgate checked
for this host: the handoff session made for this target on this host, or a
ticket for this target. Anyone else is `<public>`.

WebSocket messages of an anonymous visitor may have up to 8 MiB: see "The
largest WebSocket message through a web target".

## Who a target is told a ticket visitor is

A ticket can be handed on as a link, so whoever holds it need not be the user
it was issued for. A web target is told the ticket's user only when its
configured `headers` hold `X-Cove-Backend-Token` with a non-empty value (the
name in any letter case). That header is how a backend knows a request came
through Warpgate, so only such a backend can rely on the name. There is no
option to set. What a target receives, on plain and WebSocket requests alike:

| Request | `X-Warpgate-Username` | `X-Warpgate-Authentication-Type` |
|---|---|---|
| ticket session, target with a backend token | the ticket's user | `ticket` |
| ticket session, any other target | not sent | `ticket` |
| signed-in user, any target | the user | `user` |
| anonymous visitor of a public target | not sent | not sent |

- An app must treat a request with type `ticket` and no name as nobody in
  particular: it is no user of the app, and gets only what anyone holding the
  link may have. An app that is sent the name must read the type too: the
  visitor holds that user's ticket and has not signed in as them.
- Only the target's configured headers count. An `X-Cove-Backend-Token` the
  visitor sends does not, and a name or type the visitor sends is never
  forwarded, in any letter case or with `_` for `-`.
- A cove backend needs the header configured on its target to keep receiving
  the name.
- Only the headers to the target change. Access checks, the logs, recordings
  and revocation still know the ticket's user.
- Any other app behind the gateway receives `X-Warpgate-Authentication-Type:
  ticket` alone.

## When nothing answers at a web target

A browser that opens a web target it may use, while nothing takes the
connection at the target's address (refused, unreachable, timed out, or a Unix
socket that isn't there), gets a page: "This page isn't up right now", with a
link to try again. The status stays `502`.

- **Only a browser navigation gets it.** Anything else, such as an API call,
  `curl` or a script's `fetch`, keeps the short `text/plain` 502 with a
  reference. A WebSocket upgrade is unchanged too.
- **Only after the access checks**, so a visitor who may not open the target
  never sees it.
- **It says nothing about the target, its owner or the reason.** The reason is
  in the log.
- **It loads nothing**, from `/@warpgate/assets` or anywhere else, so it looks
  the same to a visitor without a session on that host. A test checks this.
- **It checks again every five seconds**, after a `GET` only, while the page is
  in view, and for ten minutes at most. Each check is a request to the target,
  so it counts as traffic to a machine that sleeps when idle.
- **A target that took the connection and then failed** (a TLS error, a broken
  answer) and a name that doesn't resolve keep the general error page. A 502
  the app itself sends is passed on.

## A web target that closes idle connections

Warpgate reuses a connection to a web target only within four seconds of its
last use, so a machine that was paused for longer gets its first request on a
new connection. If a reused connection breaks before the answer, a `GET` or
`HEAD` without a body is sent once more on a new connection, so the target may
see it twice; any other request is sent once and gets the `502`.

## A web target that redirects

- **A redirect to the target's own address** reaches the browser as a path on
  the host the browser is on. The target's host and port are compared without
  any credentials in the target's `url`, and a default port counts as no port:
  `http://app` and `https://app:443` are the same address. The path starts with
  exactly one `/`: `Location: http://app//wiki` arrives as `/wiki`.
- **A redirect to any other address**, another port of the same host included,
  is passed on as the target sent it.
- **From `http` to `https` on the same host and port**, Warpgate follows the
  redirect itself, once, when TLS is `Preferred`. It does not for a target with
  a `path_allowlist` or with `signed_statement` on: the browser gets the
  redirect and asks for the new path itself, so that the list is checked, and a
  statement made, for each address.
- **Such a target needs an `https` URL** if it only takes `https`. A redirect
  that changes nothing but `http` to `https` would lead the browser back to the
  address it just asked for, so it gets a `502` instead, body `This target
  cannot be opened as it is set up. The reason is in Warpgate's log.` One log
  line, at warning level, names the target and says that it needs an `https`
  URL. A redirect that also sets a cookie reaches the browser, as the target may
  answer the next request with the page; if it does not, the browser stops. It
  carries `Cache-Control: no-store`, in place of the target's own value, so the
  browser asks again.

## A WebSocket whose receiver is slow

This holds for WebSockets to web targets, to the Kubernetes API and to another
Warpgate node of the cluster, in each direction on its own.

- **A slow receiver slows the sender down.** Up to 4,096 messages or 32 MiB,
  whichever comes first, wait in Warpgate. After that Warpgate reads nothing
  more from the sender until there is room. The message that waits for room
  comes on top of this, and one larger than 32 MiB is let in once nothing else
  waits. Messages keep their order.
- **The other direction goes on** while one waits.
- **A receiver that finishes no message for 300 seconds** while Warpgate waits
  for room ends the connection, and what waits is dropped. Only whole messages
  count, so a very large one has to be taken within that time. While there is
  still room, this limit does not run, unless the sender has closed (below).
- **Pings and a close wait their turn too.** While a direction waits, Warpgate
  does not see that its sender has closed the connection until there is room
  again.
- **Many pings do not hold messages back, nor pile up.** After 32 pings from a
  side, Warpgate reads nothing more from it until the answers, and the message
  on its way to it, are sent, for 10 seconds at most.
- **A limit holds beside the queue.** At most 65 MiB (9 MiB for an anonymous
  visitor of a public target) is handed over for sending to one side and not
  sent yet. Further answers to pings are dropped then.
- **The end of the user's session** still ends the WebSocket at once, also while
  a direction waits. One closed early while its WebSocket goes to another node:
  see below.

### When one side closes

**The other side still gets everything that was sent before**, in order, and
then the close frame with its code. For `kubectl exec` that includes the end of
the output and the exit status.

- **What the slow side sends meanwhile**, pings included, is dropped. It does
  not end the connection.
- **While messages still wait**, the connection ends when the slow side finishes
  none for 300 seconds, and at the latest one hour after Warpgate has seen the
  other side close. What still waits then is dropped.
- **Once the last one, the close frame, is handed to the operating system**,
  Warpgate keeps the connection until the slow side has answered or hung up, for
  10 seconds at most.
- **On a very slow connection the last part can be missing.** What was handed to
  the operating system may still be on its way when those 10 seconds are over.
  It arrives all the same, unless the receiver sends something after that, a
  ping for example: this resets the connection. The same holds for a receiver
  that has only stopped reading for a while, such as a paused
  `kubectl exec … | less`: if it sends something after those 10 seconds, the end
  of the output and the exit status can be missing.
- **A receiver that has vanished without hanging up** holds the connection just
  as long: up to 10 seconds when everything was handed over, up to 300 seconds
  after the last message it took when more waits. On a target with
  `single_websocket` it holds the one viewer slot until then. Meanwhile the same
  user gets in at once with a new socket on a full sign-in, which takes the slot
  over; everyone else, a ticket session included, gets the `409`. Closing the
  session that holds the slot frees it at once.

### When a session is closed and its WebSocket goes to another node

In a cluster, a web terminal or desktop can be open on one node while its
session runs on another. **Closing that session ends the WebSocket too**, also
while messages wait. So does closing the browser session it was opened from, or
all of the user's sessions. The live view of a recording on another node ends
with the viewer's browser session, or all of the viewer's sessions.

1. As soon as the node the browser is connected to is told of the close, nothing
   more the user sends is passed on.
2. For up to one second the browser still gets what the other node sends, so
   that the message that says why, and the close frame, can arrive.
3. Then both connections are cut.

A WebSocket asked for from a browser session that is already closed gets a
`410`, and the other node is not asked. A browser session that reaches the end
of its own lifetime is cut at once, without that second.

- **Without being told, the node finds out by itself.** Every 15 seconds it
  reads in the database whether the session, or the browser session, has ended.
  The WebSocket then ends within about 15 seconds, plus the second above. If the
  database cannot be read, the WebSocket goes on and the next read counts;
  Warpgate logs a warning, at most one every 15 seconds.
- **A session that is over by itself** still leaves a slow browser its last
  messages: once Warpgate has read the other node's close frame, only the
  browser session is looked at. If so much waits that the close frame is not
  read yet, the end of the output can be missing.
- **Connecting to the other node takes 10 seconds at most.** After that the
  answer is a `502`. If one of the sessions is closed meanwhile, or the browser
  session reaches its end, the answer is a `410` with `Cache-Control: no-store`,
  and the connection to the other node is cut. Both hold for ordinary requests
  that go to another node too.
- **A session that ends after the other node has answered, but before the relay
  starts,** leaves the browser nothing: its WebSocket opens and is cut at once.
  The second above is only for a WebSocket that was already open.

## The largest WebSocket message through a web target

| Who | One message | One frame |
| --- | --- | --- |
| An anonymous visitor of a public target (served as `<public>`) | 8 MiB | 8 MiB |
| Anyone else, a ticket's user included | 64 MiB | 16 MiB |

- **The limits are the same in both directions**, and there is no option to
  change them.
- **A message is passed on whole**, in one frame, however many frames it came
  in.
- **A larger message ends the WebSocket.** Its sender gets a close frame with
  code 1009 (message too big). The other side gets nothing of that message.
  After one second it is sent the same close frame, and then both connections
  end. Warpgate logs one line, at error level, with the size and the limit.

## One viewer per web target, and the paths it serves

Three options on a web target's HTTP options, all off by default. A desktop
viewer target uses all three.

- **`single_websocket: true`** serves one WebSocket at a time on the target,
  whatever its path. The count is per target, not per path, so another spelling
  of a path gets no second socket. A different user is refused with `409`,
  `text/plain`, body `A viewer is already connected to this desktop.`, before
  the upgrade and before anything connects upstream. The same user (by user id)
  opening a new socket on a full sign-in, after passing the full sign-in and
  access checks, takes the place of the old one: the old socket is closed
  first, and if it does not close within a few seconds the new one gets the
  `409` instead. A ticket session never takes a socket over, even from its own
  user: it gets the target only when no socket is open. Two sockets are never
  live together. Removing the user's access, changing the target's
  hostname, or deleting the target, ends the socket. Refused together with `public: true`, since a public request
  names no user. The count is held in one Warpgate node's memory, so while
  the live nodes on the database are anything but this one node (another
  node, this node's own heartbeat gone stale, or a node list that cannot be
  read) every socket to the target is refused with `503`, body `This
  desktop's one-viewer limit cannot be held while several Warpgate nodes are
  live.`
- **`path_allowlist: [..]`** forwards a request only when its path equals an
  entry exactly, byte for byte: no decoding or normalising, so `//ws`, `/ws/`,
  `/%77s` and `/ws;x` do not match `/ws`. The query string is not part of the
  match. Anything else gets `403`, body `This path is not served for this
  target.` Only GET and HEAD are forwarded. Any other method on a listed path
  gets `405`, body `This method is not served for this target.`
- **`websocket_paths: [..]`** lists the only paths a WebSocket upgrade is
  served on, matched the same way. Once `path_allowlist` is set, an unset
  `websocket_paths` serves no upgrade at all, so a socket route the upstream
  adds later is refused without anyone listing it.

Entries in both lists start with `/` and hold no `?`, `#`, `%` or `//`. The
admin API refuses a target whose entries do not.

An upgrade path goes in `websocket_paths` only. An upgrade is checked against
`websocket_paths` and never against `path_allowlist`, so `/ws` need not, and
for a viewer should not, be in `path_allowlist`: there it would also forward
a plain `GET /ws`. Static paths are separate entries each: `/` and
`/index.html` are two entries, and `/ws/` does not match `/ws`.

### Setting them

The three fields sit in a web target's `options` (the object whose `kind` is
`"Http"` in the admin API), set on `POST /@warpgate/admin/api/targets` or `PUT
/@warpgate/admin/api/targets/{id}`, or in a GitOps resource file.
A `PUT` replaces the whole `options` object, so send every field you want
kept. Other target kinds have no such fields.

| Field | Type | Unset means |
|---|---|---|
| `single_websocket` | boolean | `false`: any number of sockets |
| `path_allowlist` | array of strings | every path and method is forwarded |
| `websocket_paths` | array of strings | upgrades on any path, unless `path_allowlist` is set, then none |

A desktop viewer target's `options`, for example:

```json
{
  "kind": "Http",
  "url": "http://10.0.0.5:80",
  "single_websocket": true,
  "path_allowlist": ["/", "/index.html", "/client.js", "/worker.js",
                     "/audio.js", "/favicon.ico", "/inter.woff2", "/healthz"],
  "websocket_paths": ["/ws"]
}
```

The access log records `TargetViewerConnected`, `TargetViewerTakeover` (old
and new session ids and client addresses), and `TargetViewerDisconnected`
(duration and reason). A refused viewer is recorded as
`TargetViewerRefused`, naming who holds the target, at most once a minute
for each user and target, because a refused page retries every second.

Whoever sets the lists for an upstream pins its version and re-reads its
routes when the pin moves.

## Sign-in handoff limits

Each step of a handoff is rate-limited per client address, on each node. A
redeem past the limit gets 429 only if its token counts for nothing: one that
can still be redeemed is, as its start was limited already.

- Behind a reverse proxy or tunnel that connects to Warpgate from 127.0.0.1
  (nginx, cloudflared), every client has that one address, so all of them
  share one rate-limit bucket. On such a deployment set
  `http.client_ip_header` to the header the proxy fills with the client's
  address (for example `CF-Connecting-IP` behind cloudflared).
- One host's share of the handoff store is small: a handful of client
  addresses (about 5 to 9) opening handoffs as fast as the rate limit allows
  can block new sign-ins to that host until their entries expire.

## Who is signed in, on an SSH target: `WARPGATE_USERNAME`

Before each shell and each command (exec) an SSH client starts on a target,
Warpgate asks the target to set these variables on that channel, in this
order:

1. `WARPGATE_USERNAME`: the name of the signed-in Warpgate user, or of the
   ticket's user.
2. `WARPGATE_AUTHENTICATION_TYPE`: `user`, or `ticket` for a ticket session.
3. The target's own `env`: a map of names to values in the target's SSH
   options, set through the admin API or a GitOps file. The admin UI does not
   show it.

- **A client cannot choose them.** A client's request to set a variable whose
  name starts with `WARPGATE_` never reaches the target, on any channel. It
  is logged as a warning with the name and without the value. The match is
  exact, upper case only; every other variable passes as before.
- **An administrator can.** The target's `env` is sent last, so with OpenSSH
  a `WARPGATE_USERNAME` in it replaces the user's name for everyone on that
  target.
- **The target must accept them.** OpenSSH drops a variable `AcceptEnv` does
  not list. Warpgate asks for no reply and starts the shell or command
  anyway, so a target that needs the name must refuse to run without it.
- **Not sent:** on a subsystem channel (SFTP), and in the browser's SSH
  terminal (web SSH).
- A shell or command requested while the target menu is open, or while an
  administrator's approval is pending, is sent the first two but not the
  target's `env`. One requested later on the same connection gets all three.
- The values of `env` can be secrets: session records and the GitOps plan and
  audit keep the names and blank the values.

## A ticket on a Kubernetes target that is sent the user's name

A Kubernetes target whose `impersonation` is `warpgate_username` is sent the
Warpgate user's name in `Impersonate-User`, so the cluster lets the request do
what that user may do there. Whoever holds a ticket need not be the user it was
issued for. So on such a target a ticket works only while the user it was issued
for may use the target by a role of their own.

- Without such a role a request is answered with HTTP 403 and a message that
  says why. It is never sent on without the name. Warpgate logs one warning for
  it, with the ticket's id, the user's name and the target.
- The role is checked on every request, so one that is withdrawn or expires
  counts from the next request on, in a session that is open already too. The
  session the ticket opened is closed, with the streams in it (`exec`, `attach`,
  a watch): at once when the role is withdrawn, within about 5 seconds when it
  expires. That holds for every ticket on such a target, whoever issued it.
- A request that waits for an administrator's approval, or for that of the session
  it joins, is checked again once that is given. If the role was withdrawn
  meanwhile, it is answered with HTTP 403 and not sent on. The ticket's use for
  that session is spent, and the session is closed within about 5 seconds. A later
  request needs the role again and then opens a new session, which spends another
  use.
- Any other refused request spends no use of the ticket and opens no session.
- With `impersonation` off or `allow_all` a ticket needs no role, as before.

## Limited accounts: before you list one

**The users that exist already.** Giving a user a role changes neither their
credentials nor their sign-in rules, whoever set them. So before you list an
account in `http.access_role_name_prefixes`, look at the users it may give a
role to, and at those it created:

- Credentials the person did not add themselves: passwords, public keys,
  one-time codes, SSO entries and certificates. Remove what nobody can account
  for.
- A credential policy weaker than the server's default.

Look at a user in the same way before you give them a role when a listed account
created them.

**The addresses the gateway reaches.** Which addresses a target connects to is
not limited, and there is no setting for it. That includes the gateway's own
machine (`127.0.0.1`, `::1`) and, on a cloud server, the address where the
machine gets its own credentials (`169.254.169.254`). Close off in the network
what a listed account must not reach from the gateway.

**The gateway's own SSH keys.** A target that signs in with a public key and names
no key is offered the gateway's default keys. A listed account can therefore sign
in on every machine that trusts them. Let only machines trust them that every
listed account may reach.

**An account that a cove server uses.** Do not list it yet. cove adds and deletes
people's public keys for them, and when somebody is offboarded it deletes their
keys and their user. For a user it did not create, a listed account is refused with
403 when it adds a key or deletes the user. It deletes a public key only while every
access role the user holds is inside its prefix. List it once the notes of your cove
version say so.

## Limited accounts: whose sessions they see and close

An account listed in `http.access_role_name_prefixes` shares the gateway with
other instances.

**Do not list an account yet.**

In the admin API (`/@warpgate/admin/api`):

- `GET /sessions` and `GET /sessions/{id}` show it an open or ended session
  that touched a target it created, without the session's other targets, and a
  session on no target yet whose user holds a role inside its prefix that is
  not revoked.
- `POST /sessions/{id}/close` ends the whole sign-in, and answers:

| Session | Answer |
|---|---|
| only on its own targets, or on none and of a user bound to its prefix | 201 |
| also on a target it did not create | 409, `this session is also open on targets of another instance; only that instance's targets keep it` |
| none of its targets, or a user outside its prefix | 403, `this user can only change targets it created` |
| unknown or already ended | 404 |

- `GET /hidden-sessions?username=<name>[&target=<id>...]` answers
  `{"remaining": true}` or `{"remaining": false}`: whether that user (matched
  ignoring case) has an open session the account cannot close. It names no
  session and no target.
  - Without `target`, every such session counts.
  - With `target`, only one that still reaches one of those targets. A target
    the account did not create, or that does not exist, is refused with 403,
    `this user can only change targets it created`.
  - It is always `false` for an account that is not limited, and for a name
    nobody has.
  - A gateway without this question answers 404.

**When Warpgate cannot tell, the answer is `true`; ask again.** After access
is taken away it stays `true` until the running requests have ended on every
node. A node that does not answer counts as still running one until it is
dropped from the cluster, about 45 seconds after its last sign of life. That
includes the entry a node leaves behind when it stops without shutting down,
also on a gateway of one node.

A rename ends the user's open sessions. One that is not closed yet keeps the
name it was opened under. After a rename, ask for the new name: the answer also
covers sessions opened under the old one, and counts them as remaining because
the list by the new name does not show them.

## Limited accounts: which roles they give and take back

An account listed in `http.access_role_name_prefixes` gives a user a role,
changes its expiry and takes it back (`POST`, `PUT` and `DELETE`
`/users/{id}/roles/{role_id}`) when the role's name starts with its prefix,
whatever other access roles the user holds. So two instances can share a user,
and each can take its own role back.

- A role outside the prefix is refused with 403.
- A user who holds an admin role is refused with 403.
- An expiry that has passed is refused with 403, on `POST` and `PUT`. To end a
  user's access, take the role back.
- A role can be given to any other user: one who never had a role, and one
  whose roles were all revoked, too. So an account can give a role back to
  someone whose only role it took away.
- Changing anything else about a user (credentials, editing, deleting) still
  needs every role of the user to be inside the prefix.

## Limited accounts: what they can name

An account listed in `http.access_role_name_prefixes` is refused with 403 when
a request names something that is not its own:

- `POST /ssh/check-host-key`: a target it did not create. For its own target, when
  the key of a jump host on the way is not trusted, the answer names a jump host
  the account did not create without its address.
- `POST /targets` and `PUT /targets/{id}`: a `jump_host` it did not create. This
  holds for an update that leaves the jump host as it is, too.
- `POST /tickets`: a target it did not create. The user can be anybody: a ticket
  opens only its one target, and gives no access to the user's profile or to the
  admin API.
- `POST /secret-backends/resolve-test` and `GET /secret-backends/{id}/usage`:
  always, as they reach every secret reference on the gateway.

## Limited accounts: what they can put on a target

Which addresses a target connects to is not limited: the account can enter any
host the gateway reaches. This section covers what the target carries there. It
also means that an account can create a target at an address that another instance
uses. Neither of the two then changes the known host keys of that address (see
[below](#limited-accounts-which-ssh-host-keys-they-change)); an administrator does.

**Set `WARPGATE_ENCRYPTION_KEY` before you list an account.** Without it, stored
passwords are plain text, and one that an administrator entered on the account's
target counts as typed in by the account. Secret references, stored SSH keys,
certificates and the cloud identity are recognised either way.

For an account listed in `http.access_role_name_prefixes`, `POST /targets` and
`PUT /targets/{id}` answer 403 in the cases below. The text starts with the name
of the field, as in `` `auth.password`: this user cannot use … ``.

**A credential stored on the gateway,** unless the target already has the same
one:

| Field | Refused |
|---|---|
| `auth.password`, `auth.token`, `auth.private_key` | a secret reference (`secret://…`), or a stored secret in the encrypted form that `GET` returns |
| `auth.key_id` | any stored SSH key; without `key_id` the default keys are used, see below |
| `auth.backend` | SSH certificates signed by a secret backend |
| `auth.kind` | `iam_role`, the gateway's own cloud identity |

**The default SSH keys while there are none.** An SSH target with
`auth.kind: publickey` and no `key_id` uses the keys marked as default. If no key
is marked, every stored key is offered to it, so the account can then neither
create nor update such a target, not even its name. Mark a key as default before
you list an account, and keep one marked: a target that already exists is not
checked again when the mark is removed.

**A change of the connection while such a credential stays.** The connection is
the address (`host`, `port`, `cluster_url`, `kdc_url`, `jump_host`), the TLS and
algorithm settings in either direction, the user name, `domain` and
`impersonation`.

- This includes a password the account entered itself: once it is stored
  encrypted, send it again in plain text together with the change.
- A target used as a jump host keeps its connection while a target behind it,
  directly or through further jump hosts, has a stored credential.
- `env`, `default_database_name`, `idle_timeout`, `protocol_version`,
  `compression` and `interactive_logon` can change freely.

**A `unix_socket`.** The account cannot set one. On a target that already has
one, it can leave it in place and change only `external_host`, `public`,
`single_websocket` and `sign_out_return`, or remove it.

Apart from the default SSH keys above, an update that sends the options as `GET`
returned them passes these checks, whatever it changes in the target's name,
description or limits.

## Limited accounts: which SSH host keys they change

An account listed in `http.access_role_name_prefixes` adds and deletes known host
keys (`POST /ssh/known-hosts`, `DELETE /ssh/known-hosts/{id}`) for the host and
port of an SSH target it created. It gets 403 when another target relies on the
same address too:

- a target it did not create, one without a recorded creator included;
- one of its own targets with a stored credential, as in the table above. A
  password the account entered counts once it is stored encrypted.

A target relies on its own address and on those of the jump hosts it goes
through. Letter case, a final dot and the ways to write an IP address make no
difference between two addresses here. A name and the IP address it stands for are
two addresses. A known key itself belongs to exactly the spelling it was added for,
letter case included, on every database.

What this means for the account's own SSH targets:

| Target | New machine at a new address | Machine rebuilt at the same address |
|---|---|---|
| default SSH keys, or a password stored in plain text | add the key | delete the old key, add the new one |
| password stored encrypted | create the target without the password, add the key, then update the target with the password | delete the target if nothing else uses the address, which removes the known key, then as for a new machine; or update the target to the default SSH keys, replace the known key, enter the password again |
| credential set by an administrator | an administrator adds the key | an administrator replaces the key |

`GET /ssh/known-hosts` still lists the keys of all addresses where the account has
a target.

When the account changes the `host` or `port` of its target, the known host keys of
the old address are deleted, unless another SSH target has the host in exactly the
same spelling and the same port. The same happens when a target is deleted, by
anybody. When an administrator who is not listed changes the address, the keys
stay.

**Connecting to a host whose key is not known.** When a limited account created the
target, or the jump host on the way:

| The target or jump host has | What happens |
|---|---|
| a stored credential, as in the table above | The connection is refused before anything is sent to that host to sign in, for everybody, SSH and web terminal alike. The text says that the host key has to be added first |
| default SSH keys, or a password stored in plain text | The setting for unknown host keys decides, as before. An accepted key is stored if the account could add it itself. If not, the question says so, the connection goes on, and the question comes again the next time |

- The refusal goes by who created the target or jump host that has the stored
  credential. An administrator's target behind a limited account's jump host is not
  covered: its own host key follows the setting for unknown host keys.
- Who connects makes no difference, administrators and tickets included. An
  administrator who wants a key stored adds it with `POST /ssh/known-hosts`.
- A key is not stored either when the target was deleted or moved to another
  address before the question was answered.
- **With the setting for unknown host keys on "Don't check host keys at all"**, none
  of this applies, and a stored credential goes to whatever answers at the address. Choose
  another mode before you list an account.

So for a stored credential: create the target without it, add the host key, then
set the credential.

**Before you put a stored credential on any SSH target,** your own included, check
`GET /ssh/known-hosts` for its address and for those of its jump hosts, and remove
every key you cannot confirm, whoever had a target there before. The rules above
apply to new keys: one from before the account was listed, or one it added or
accepted earlier, stays trusted.

### Before upgrading: known host keys on MySQL and MariaDB

This holds for everybody, whether an account is listed or not. A known host key
now belongs to exactly the spelling of its host, letter case included. MySQL and
MariaDB by default also found it for another spelling; PostgreSQL and SQLite
already compared exactly.

- **What to compare:** `GET /ssh/known-hosts` with `GET /targets`. Look for a key
  and an SSH target with the same port, whose hosts differ only in letter case.
- **What happens:** the key counts as unknown for that target. The setting for
  unknown host keys decides, and a limited account's target with a stored
  credential is refused until the key is added.
- **What to do:** add the same key under the target's spelling
  (`POST /ssh/known-hosts`), or change the target's host to the key's spelling.

## Limited accounts: whose credentials they read

An account listed in `http.access_role_name_prefixes` reads a user's credentials
(`GET /users/{id}/credentials/…`) as follows:

| List | Whose |
|---|---|
| `passwords`, `otp`, `sso`, `certificates` | users whose credentials it may add: it created the user, who holds at least one access role, only roles inside its prefix, and no admin role |
| `public-keys` | users it created, and users who hold an access role inside its prefix, or one that opens a target it created, that is not revoked or expired. Their other roles do not matter |

- Its own account is always included.
- Anything else is refused with 403. A user without public keys is the
  exception: `public-keys` then answers with an empty list for anybody, so an
  account can still ask after it has taken away a user's last role.
- Which credentials it adds and deletes has not changed. `GET /tickets` lists the
  tickets for the targets it created.

## Limited accounts: which users, roles and keys they find

For an account listed in `http.access_role_name_prefixes`, the lists of the admin
API hold only what is in its sight. What is left out is not mentioned or counted.

- **A role is in sight** when its name starts with the account's prefix, or when it
  opens a target the account created.
- **A user is in sight** when it is the account itself, was created by it, or holds a
  role in sight that is not revoked or expired.

**Giving a user a role puts the user in sight.** The account can give a role inside
its prefix to any user without an admin role. For as long as the user holds it, the
account sees that user's description, credential policy, rate limit, directory link
and allowed IP ranges, and reads the user's public keys. It does not read the user's
other credentials.

| Request | Answer |
|---|---|
| `GET /users`, also with `search` | users in sight. When `search` is a user's whole name, in any letter case, that user is found too, whoever it is |
| `GET /users/{id}` | a user in sight as before; anybody else with `id` and `username` only |
| `GET /users/{id}/roles` | the user's roles in sight, revoked and expired ones included as before; an empty list for a user without any |
| `GET /users/{id}/roles/{role_id}` | 404 for a role out of sight |
| `GET /users/{id}/admin-roles` | unchanged, for any user: an account that keeps a user has to be able to warn about its admin roles |
| `GET /roles`, also with `search` | roles in sight |
| `GET /role/{id}`, `GET /role/{id}/users` | 404 for a role out of sight |
| `GET /role/{id}/targets` | unchanged: the targets the account created, for any role |
| `GET /admin-roles` | an empty list |
| `GET /admin-roles/{id}`, `GET /admin-roles/{id}/users` | 404 |
| `GET /ssh/own-keys` | the keys marked as default, and those its own targets use |

- A user found by its whole name only, or read by `id` while out of sight, has an empty
  `description`, and `credential_policy`, `rate_limit_bytes_per_second`,
  `ldap_server_id` and `allowed_ip_ranges` are null. So `ldap_server_id: null` does
  not say that such a user has no link to a directory.
- In the lists and in the requests above that answer 404, a role out of sight looks
  like one that does not exist. Requests that name a role by `id` can still tell the
  two apart: giving, changing or taking back a role out of the prefix answers 403,
  and `GET /role/{id}/targets` answers with a list, which is empty when the role
  opens none of the account's targets.
- `GET /users` without `search` can no longer be used to look for names that other
  accounts' users have. A `search` for a whole name returns every spelling of it that
  differs only in letter case, accented letters included.
- `POST /targets` and `PUT /targets/{id}` with an `external_host` that is taken still
  answer 409. The text names the other target only when the account created it.
- `GET /ldap-servers/{id}/users` still lists the whole directory, to an account that may
  create users.

Administrators who are not listed, and the admin token, get everything as before.

## Limited accounts: what they cannot read

These cover every instance on the gateway, so an account listed in
`http.access_role_name_prefixes` always gets 403:

- `POST /logs`, whatever the filter, audit entries included
- `GET /login-protection/blocked-ips`, `/login-protection/locked-users` and
  `/login-protection/status`
- `GET /gitops/history` and `/gitops/history/latest`
- `GET /parameters` and `GET /secret-backends/summary`

`GET /@warpgate/api/info` still answers it, without `gitops_sync`.

## Usernames that differ only in case

A username stands for one account, whatever the case of its letters, accented
letters included: `Émile` and `émile` are one name, `emile` is another. A new
user or a rename is refused when another account already has the name.

A database can still hold accounts whose usernames differ only in case. For
those:

- Signing in with a password, a key or SSO is refused under every spelling, the
  same way as for a name nobody has. Failed attempts under the name count
  against the client address, and lock none of the accounts.
- API tokens, tickets and Kubernetes client certificates belong to an account,
  not to a name, and keep working.
- At start-up, one warning in the log lists the usernames concerned.

The way out is to rename all but one of the accounts, in the admin UI or with
`PUT /@warpgate/admin/api/users/<id>`. That request replaces the whole record,
so send the one `GET` returned with only `username` changed. When no
administrator can sign in, either:

- run Warpgate with `--enable-admin-token` and the token in
  `WARPGATE_ADMIN_TOKEN`, and send the request with the token in
  `X-Warpgate-Token`; or
- create another administrator:
  `warpgate --config <config> create-user <new username> --role warpgate:admin`,
  with the password in `WARPGATE_NEW_USER_PASSWORD`.

`warpgate recover-access` refuses an account whose name is shared, and prints
these steps: a new password alone would not let it sign in.

### Renaming a user

A rename, a change of case included, ends the user's open sessions on every
node, as a change of the allowed IP ranges does, and a sign-in in progress is
refused where it completes. An administrator who renames their own account signs
in again. A lockout and the counted failed attempts move to the new name;
deleting a user removes them. What an earlier user left under a name is removed
when a user is created with that name or renamed to it. An approval remembered
for an account is not used for another account that takes the name later.

Three settings in the config file name users by username, and a rename does not
change them:

- `http.access_role_name_prefixes`
- `http.api_token_service_users`
- `step_up_interval.exempt_users`

An entry stays with the old name: it no longer applies to the renamed user, who
is then not limited by `http.access_role_name_prefixes`, and it applies to a
user who takes the old name later. Whoever renames a user listed in one of them
must change the entry together with the rename.

## Which user an SSO sign-in is: `match_by`

Each entry of `sso_providers` in the config file has a `match_by`, which says
which claim of the provider is compared with the users' SSO credentials:

- `email` (the default) compares the `email` claim with the credential's
  e-mail. It considers the credentials that name this provider and those that
  name none. The claim must be there, and a provider that reports the e-mail as
  unverified is refused.
- `subject` compares the `sub` claim, exactly, with the credential's subject.
  It considers only credentials that name this provider. The `email` claim is
  not needed.

The same holds in the browser and for a Kubernetes sign-in with an OIDC token.
The provider's name in a credential is compared exactly with its `name` in the
config file, letter case included.

An e-mail is compared without regard to the case of the letters A to Z, and
otherwise exactly: `Alice@example.com` is `alice@example.com`, but `é` is not
`e`, and `É` is not `é`. The answer is the same on SQLite, PostgreSQL and MySQL.

**Before upgrading, on every database:** until now, an e-mail that several users
have signed in one of them. After the upgrade it signs in nobody. So look for
e-mails that more than one user has, without regard to the case of A to Z and
including the credentials that name no provider, and leave each with one user.
This query changes nothing and lists the pairs, on PostgreSQL, MySQL and SQLite:

```sql
SELECT a.email, a.provider, ua.username, b.email, b.provider, ub.username
FROM credentials_sso a
JOIN credentials_sso b
  ON LOWER(REPLACE(a.email, 'I', 'i')) = LOWER(REPLACE(b.email, 'I', 'i'))
  AND a.user_id < b.user_id
  AND (a.provider = b.provider OR a.provider IS NULL OR b.provider IS NULL)
JOIN users ua ON ua.id = a.user_id
JOIN users ub ON ub.id = b.user_id;
```

It may also list e-mails that differ in more than the case of A to Z, such as
`É` and `é`, or on MySQL `é` and `e`. Those are different e-mails after the
upgrade. Two users with the same e-mail at two different providers are not
listed, and both can sign in.

SQLite is the case to look at closely: there `Alice@example.com` and
`alice@example.com` worked side by side for two users. After the upgrade they are
one e-mail, which signs in neither. The query finds them.

**On MySQL, also:** an e-mail that matched only because of the database's
collation (`é` for `e`, a trailing space), or a provider's name in another letter
case, no longer matches after the upgrade. With `auto_create_users`, such a
sign-in creates a second account if the credential has no stored subject and the
user name is free. So correct such credentials before the upgrade.

An e-mail that matches credentials of more than one user signs in none of them,
not even the one whose credential is spelled exactly the same, and
`auto_create_users` creates no account for it. The browser gets
`no_matching_user`, and a warning in the log gives the provider, the e-mail and
the ids of the users. A Kubernetes client gets a 401, and the attempt counts as
a failed sign-in for its IP address, so repeated ones can block that address.
Several matching credentials of one user are no problem.
The way out is to remove the e-mail from all but one of the users, in the admin
UI, or to match by subject.

The admin UI and the admin API do not let a second user have an e-mail in the
first place. Entering one in an SSO credential, or changing one to it, is
answered with HTTP 409 and a text that says why, if one sign-in could match it
together with a credential of another user:

- E-mails and provider names are compared as above, and a credential without a
  provider meets those of every provider.
- At a provider with `match_by: subject` the e-mail plays no part, so users may
  share one there. Look for shared ones before setting such a provider back to
  `email`.
- The same user may have an e-mail in several credentials.
- A credential whose e-mail is shared already can still be edited, as long as
  the edit does not share it with yet another user.
- The text names the other user, except to an account listed in
  `http.access_role_name_prefixes`.
- On PostgreSQL and MySQL, two requests at the same moment that give one e-mail
  to two users can both succeed. Then it signs in neither of them, as above.

With `email` and `auto_create_users`, an e-mail that no credential has creates no
account if a credential that names the provider already has the sign-in's
subject: the user's e-mail has changed at the provider. The answer is the same
as for an e-mail of several users, and the warning in the log names the
credential. Change its e-mail to the new one.

### Moving to `match_by: subject`

`subject` is the better choice: a provider keeps a user's `sub` when the e-mail
changes, and does not give it to somebody else. With `email`, Warpgate collects
the subjects for the move:

- Once a sign-in is accepted, its subject is stored in the credential it
  matched. In the browser that is after every factor the user needs; for
  Kubernetes it is after the lockout and address checks, and before a web
  approval the target may ask for. A sign-in refused before that stores
  nothing. An account that `auto_create_users` creates has its subject from the
  start.
- Only a credential that names the provider gets a subject; of several that
  match, one that has none yet. One that already has another subject keeps it,
  and a subject that another credential at the provider has is not stored again. Both are logged as a warning, and the
  sign-in goes on.

To move:

1. See that every user has an SSO credential that names the provider. If a
   credential names none, its user may sign in through several providers with
   it: add one credential for each of them, with the e-mail used there, before
   removing the one without a name. Naming one provider in it instead locks the
   user out at the others.
2. Let the users sign in once. The admin UI shows the subject (`sub`) of each
   credential that has one.
3. Set `match_by: subject` for the provider.

A user whose credential has no subject by then cannot sign in to their account
through the provider until an administrator enters it. The admin UI has the
field for it once the provider matches by subject. With `auto_create_users`, a
sign-in whose `preferred_username` nobody has yet creates a new account
instead.

## A role or ticket that expires ends the sessions it allowed

Every 5 seconds each node looks for two kinds of open sessions and closes them:

- those opened with a ticket that has expired;
- those on targets other than web targets whose user no longer holds a role for
  the target. For a web target every request is checked on its own. A session
  opened with a ticket depends on a role when the ticket's origin is
  `role_access`, or when the target is a Kubernetes target with
  `impersonation: warpgate_username`, whatever the ticket's origin. Sessions of
  other tickets are not affected by roles.

What happens when that cannot be checked:

- **While the database cannot be read at all, no session is closed for this,**
  also when its role or ticket expires in the meantime: Warpgate then cannot tell
  whose expired. It logs `Failed to close sessions without role access` and
  `Failed to close sessions of expired tickets`, and closes them at the first
  check after the database can be read again.
- When only one user's access cannot be read, that user's sessions are closed
  if one of their roles has just expired, and stay open otherwise.
- Requests that are running through a web target (WebSockets, downloads) are
  ended when their access cannot be checked.

## Signing out ends what was opened from the browser

**A web terminal or remote desktop ends with the browser sign-in it was opened
from**, on every node: its connection to the target too, whether or not a
page is attached, and also while it waits for an approval. These end a sign-in:

- a sign-out, here or by the SSO provider (back-channel logout);
- a close by an administrator;
- the end of `http.session_lifetime`, or of `http.cookie_max_age` without use
  (this one is not at once, see below);
- a step-up that Warpgate forces because the HTTP step-up interval has passed, at
  the next request from that browser;
- a user who may no longer sign in, or not from that address, at the next request
  from that browser;
- a sign-in as another user in the same browser.

The user's other sign-ins, and what was opened from them, go on. The nodes are told
at once, and one that was not told finds out by itself within about 15 seconds.

A sign-in that nobody uses is ended by a clean-up that runs once a minute, and the
nodes are not told of that: what was opened from it ends up to about 75 seconds after
`http.cookie_max_age` has passed. So does a terminal or desktop without a page at the
end of `http.session_lifetime`; one with a page ends on time.

- **The page is told why:** the last message on its WebSocket is the phase `closed`
  with the reason `login_ended`, then comes the close frame. It gets them within
  one second, and nothing it sends after the end reaches the target. If the page's
  WebSocket goes to another node, or the end is found late, the reason can be
  missing.
- **A page whose WebSocket is cut** asks for the session before it connects again,
  and stops when the answer is `401`, `404` or `410`. A WebSocket asked for in a
  sign-in that has ended gets a `401`, or a `410` if the sign-in ends at that moment.
- **Who may use a terminal or desktop:** only the browser sign-in it was opened
  from. Its page, its WebSocket and closing it answer `404` in any other sign-in,
  also one of the same user, and with an API token.
- **One opened with an API token** belongs to no sign-in. All sign-ins and API
  tokens of its user can use it, and it outlives a sign-out. When the sign-in of an
  attached page ends, also at its fixed end, only that page is closed, with the
  reason `login_ended`.
- **Without a page** a terminal or desktop is kept for 60 seconds, counted from when
  the last page has left. Until then a page that comes back finds it as it was. A
  question about an unknown SSH host key also waits until the last page has left,
  and is then answered with no.
- **During a rolling upgrade** all of this holds only once every node runs this
  release. A terminal or desktop opened on a node that still runs an earlier one is
  recorded without its sign-in and keeps to that release's rules until it is closed
  or that node restarts: a page attached there goes on after a sign-out, and the
  terminal ends at the fixed end of the page's sign-in. Through such a node, the
  user's other sign-ins and API tokens can also use a terminal opened on a newer one.
  Until every node runs this release, restart the older ones soon, or close open
  terminals and desktops by hand.

What keeps a sign-in in use:

- **A web terminal or desktop with a page attached** does, also through another node.
- **What a page shows by itself does not:** the live lists of sessions, of sessions
  that wait for an approval and of sign-in requests, and the live view of a recording.
  With nothing else open, the sign-in ends `http.cookie_max_age` after the last
  request, at the next clean-up, and these close with it: up to about 75 seconds
  after that time.

## A browser session ends a fixed time after sign-in

`http.session_lifetime` (default `1day`) is how long a browser session lasts
after its sign-in, however it is used. Using it does not extend it. The browser
also drops the session cookie `http.cookie_max_age` (default `1day`) after the
sign-in, and using the session does not renew the cookie, so the shorter of the
two counts. The server enforces `http.session_lifetime`, whatever a client does
with its cookie: to shorten sessions, set both.

- Only a new sign-in starts the time again. Signing in again as the same user
  on the same session (a step-up for a sensitive action) and the change of
  session id after a sign-in keep it. A step-up Warpgate forces because the
  HTTP step-up interval passed ends the old sign-in and so starts a new one.
- A target-host session takes the time of the control-plane sign-in it was
  handed off from, and ends with it. A ticket session counts from the use of
  the ticket.
- At the limit the session loads as nothing on every node: the next page goes
  to the sign-in page, and API calls answer 401. Connections opened from it
  close at the same time: a web terminal or remote desktop is ended (its
  connection to the target too; the terminal's last screen stays on the page,
  read-only, and the page says that the sign-in ended), and WebSockets and streamed
  responses proxied to web targets, and the live views and notification
  streams of the web UI, are closed.
- A request to a web target that is still waiting ends then too: one the target
  has not answered, a page that gets the session menu and has not arrived whole,
  and a WebSocket upgrade the target has not accepted. The browser gets `410`
  with an empty body and `Cache-Control: no-store`, and Warpgate closes its
  connection to the target. A session that is closed or revoked early ends them
  the same way.
- With the defaults, a session nobody uses still ends after one day, as
  before; a session in constant use now ends one day after its sign-in.

## Rolling back to the previous release

The way back from this release is to deploy the previous release,
v0.32.0-cove.3. It refuses to start on a database this release has migrated
(`Migration file of version '...' is missing`), so the database goes back
first. `migrate-database -<count> --destructive` reverts the last `<count>`
migrations in this release's list, last one first, whatever the order they
were applied in.

The list starts with v0.30.2-cove.51's own, unchanged. The 17 migrations that
v0.32.0-cove.1 added follow it: `m00095_kubernetes_sessions` to
`m00103_ldap_object_uuid_type`, then `m00105_sso_credential_subject` to
`m00112_cove_http_signed_in`. This release adds the last one,
`m00113_cove_session_opened_from`. The count depends on the release you go back
to:

| Back to | Count | Rows left in `seaql_migrations` | Also reverted, besides those 18 |
|---|---|---|---|
| v0.32.0-cove.1 to cove.3 | `-1` | 125 | nothing: only this release's own is reverted |
| v0.30.2-cove.51 and cove.52 | `-18` | 108 | nothing |
| v0.30.2-cove.50 | `-18` | 108 | nothing |
| v0.30.2-cove.49 | `-19` | 107 | `m00104_ticket_origin` |
| v0.30.2-cove.46 to cove.48 | `-20` | 106 | and `m00100_cove_target_creator` |
| v0.30.2-cove.32 to cove.45 | `-21` | 105 | and `m00099_cove_approval_sso_stamp` |
| v0.30.2-cove.31 | `-24` | 102 | and `m00098_cove_statement_keys`, `m00097_cove_http_sso_stamps`, `m00096_cove_http_handoffs` |

A smaller count leaves a migration applied that the older release does not
know, and it refuses to start. A larger one drops data that release still
uses.

### Steps

1. Stop every Warpgate node, and keep them all stopped until step 5.
2. Take a backup of the database. What step 4 drops comes back only from it.
   Only for v0.30.2-cove.51 and earlier, to see which users lose an SSO
   credential (see "What is lost"):
   `SELECT id, user_id, provider FROM credentials_sso WHERE email IS NULL;`.
3. Only for v0.30.2-cove.31: with the database's own client (`sqlite3`,
   `psql` or `mysql`), delete every row of `http_sessions`:
   `DELETE FROM http_sessions;`. The last three reverts each refuse while any
   row remains, before they drop their table. For v0.30.2-cove.32 and later
   leave the rows: no revert needs them gone, and those releases read them.
4. Once, against the shared database, with this release's binary and config:
   `warpgate --config <config> migrate-database -<count> --destructive`, with
   the count from the table.
5. Deploy the older release.

### If step 4 stops part way

- **SQLite:** nothing has been reverted. Remove the cause and run step 4 again.
- **PostgreSQL:** each migration commits on its own, so those before the
  failure stay reverted, and the one that failed is untouched. Remove the
  cause, count the rows of `seaql_migrations`, and run step 4 again with that
  number less the table's "rows left" as the count.
- **MySQL:** the same, but each statement commits on its own too. A migration
  that failed after its first statement is still recorded, with part of it
  undone, and running it again fails on the part already done. Restore the
  backup and start again from step 3. Only `m00113_cove_session_opened_from`
  can run again: with the count `-1`, remove the cause and run step 4 again.

Do not start either release in between: the older one refuses, and this one
applies the reverted migrations again.

For v0.30.2-cove.31, step 3 relies on step 1. On PostgreSQL each of the three
reverts locks `http_sessions` against new rows only until it commits; on
MySQL and SQLite the row count is advisory. If one refuses, delete the rows
again and go on as above.

### What is lost

Back to v0.32.0-cove.1 to cove.3, only which sign-in each web terminal or
desktop was opened from, and whether a session was closed or ended by itself
(`user_sessions.opened_from` and `closed`). The rest of this section is about
going back to v0.30.2.

Back to v0.30.2-cove.51 or cove.50, what v0.32.0 added. The statement
signing keys, the creators of targets and users, the sign-in times on keys,
certificates and approvals, the login protection's exempt addresses,
`sso_auto_redirect`, ticket origins and pending closes all stay, and the
database keeps every browser session. Dropped are:

- the subject of each SSO credential. The older release matches by email
  address only, so a credential without one is deleted: that release cannot
  use it, and an empty address would match a sign-in whose email claim is
  empty. Such a user needs a new credential, with an address, to sign in with
  SSO there. A credential that has an address stays;
- the GitOps settings and sync history, and the marks of what it manages:
  those targets, roles, users and keys stay, as if made by hand;
- the admin permissions for GitOps and SSH keys. A later upgrade grants them
  again to every role that has `config_edit`;
- Kubernetes session records, and the node of each recording;
- the limits before sign-in;
- when each browser session signed in: the older release has no
  `http.session_lifetime`, only the end of the cookie (`http.cookie_max_age`);
- `user_sessions.opened_from` and `closed`, as above;
- the post-quantum settings and the post-quantum SSH host key.

Some changes stay, because their revert does not undo them:

- admin roles and SSH client keys renamed because two had the same name keep
  the new name, for example `deploy (2)`;
- the post-quantum SSH client key v0.32.0 added
  (`client-mldsa44-ed25519`) stays in the key list. The older release is
  built without that key type: a target set to use this key fails there, so
  choose another key for it;
- Kubernetes recordings this release made stay readable, but the older release
  shows the responses' bodies in them as missing;
- a blank S3 key prefix stays `/`, which reads the same recordings, and
  `users.ldap_object_uuid` keeps the type every release expects;
- on SQLite, `credentials_sso.email` stays nullable, with no empty (NULL)
  value left in it.

Options this release stores inside a target, such as post-quantum only, are
ignored by the older release, which then connects without them.

Going back further loses more:

- **v0.30.2-cove.49 and earlier:** `tickets.origin` goes and
  `tickets.self_service` comes back, true for every ticket that is not
  `admin_issued`: see "Self-service tickets approved without a user become
  role access".
- **v0.30.2-cove.48 and earlier:** who created each target and user
  (`creator_user_id`).
- **v0.30.2-cove.45 and earlier:** the sign-in times on session approvals.
- **v0.30.2-cove.31:** the statement signing keys, the latest sign-in of each
  session and handoffs under way. Every browser is signed out. A later
  upgrade makes new statement keys, so a reader of
  `x-warpgate-session-freshness` must fetch them again. That release also
  serves targets with no hostname on Warpgate's own host, whatever
  `http.serve_unbound_http_targets` says.
