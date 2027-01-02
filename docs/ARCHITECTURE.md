# Architecture

This document describes how Keymaker is built, for people who want to review it or change
it. It describes the code as it is; if the two ever disagree, the code is right and this
file needs fixing.

## Goals

- Show every classic OVHcloud API key (application key, application secret, consumer key)
  of an account on one screen: access rules, allowed addresses, dates, status, and the
  application each key belongs to.
- Say what is risky about those keys, without fixing anything on its own.
- Revoke keys, one at a time behind a typed confirmation, or every expired and refused key
  in one pass.
- Help build a new key: browse the published API routes, choose access rules, and hand them
  to the OVHcloud page that issues the key.
- Explain the model the rest of the screens rest on: an application, the keys issued under
  it, and the access rules each key carries.
- Stay small enough to be audited by someone who does not trust it.

## Non-goals

- Keymaker never receives the values of a key it helps create. No API endpoint creates an
  application, and the application secret never travels through the API: keys are issued on
  the OVHcloud `createToken` page, in the reader's own browser.
- It does not change the access rules of an existing key. The API has no endpoint for it, so
  "editing" a key is a replacement: a new key, then the revocation of the old one. The allowed
  addresses are the one field of a key the API lets anyone write, and the only one Keymaker
  changes in place.
- It does not manage OAuth2 service accounts or IAM policies.
- It does not administer any other OVHcloud service.
- It drives a single account per instance.

## Zero persistence

Keymaker writes nothing to disk. There is no database, no cache directory and no state file.

- The configuration file is opened read-only, once, at startup. The documented container
  mounts it read-only on a read-only root filesystem.
- The management credential lives in memory for the length of the run.
- The access token and the page token are generated at every start and never stored. Stopping
  the process ends every session.
- The route catalogue is held in memory; the copy of the configured region embedded in the
  binary is the fallback.
- Interface preferences (language, theme, layout) are kept in the browser's local storage.
  They say nothing about the account.

## Package layout

| Path | Responsibility |
| --- | --- |
| `cmd/keymaker` | Entry point: flags, environment, configuration, logger, HTTP server and shutdown. |
| `internal/config` | Reads the `ovh.conf` file. Never writes it, never reads ambient configuration. |
| `internal/credential` | Provider-neutral model of a key, its access rules and its status, and the `Provider` interface the HTTP layer works with. |
| `internal/legacy` | The `Provider` for application key, application secret and consumer key credentials: listing, identity, revocation guards, application resolution. |
| `internal/ovh` | The transport boundary. `Client` is the complete set of API calls; `APIClient` implements it on top of `github.com/ovh/go-ovh`. Also builds the `createToken` link and declares the rules the management key needs. |
| `internal/audit` | Pure analysis of a credential: findings with a code and a severity. Makes no call. |
| `internal/catalog` | Turns the API index and schemas into a list of routes, refreshes it in the background and falls back to an embedded snapshot. |
| `internal/httpapi` | HTTP handlers, authentication, page token, security headers and request logging. |
| `internal/logging` | A `slog` handler that removes registered secrets from every log record. |
| `internal/publicip` | Optional lookup of the public address the process is seen from. |
| `internal/web` | The embedded interface: `index.html`, `app.js`, `app.css`, Alpine.js (CSP build) and icons. |
| `tools/snapshotgen` | Maintainer tool that regenerates the catalogue of each region in `internal/catalog/snapshots/`. |
| `tools/demo` | The real server and interface on invented keys, one of each finding, with no call to the API. Outside the Docker build context, so never in the image. |

The only third-party Go dependency is `github.com/ovh/go-ovh`, which signs requests and
resynchronises the clock with the API. `.golangci.yml` enforces this with `depguard`.

## Startup

1. `--version` prints the build information and exits before anything else is read.
2. The configuration file is parsed. The application secret and the consumer key are
   registered with the log redactor before the logger is created, so no code path can log
   them.
3. `KEYMAKER_LOG_LEVEL` sets the log level. An unknown value stops the process.
4. The API client is built from that configuration only. `go-ovh`'s own loader, which also
   reads `~/.ovh.conf` and `OVH_*` variables, is deliberately not used.
5. The access token and the page token are generated (32 random bytes each).
6. The address to open, token included, is logged once.
7. The catalogue refresh starts in the background, and the server starts listening.

## Request lifecycle

Every request goes through the same chain of handlers, outermost first:

1. **Request log.** At debug level, one line per request with the method, the path, the
   status and the duration. The query string is never logged, because the address that opens
   a session carries the access token.
2. **Security headers.** `Content-Security-Policy`, `X-Content-Type-Options: nosniff`,
   `Referrer-Policy: no-referrer` and `X-Frame-Options: DENY` on every response.
3. **Authentication.** `GET /healthz` is the only route served without the access token.
   Everything else needs the session cookie. A request carrying the token in its query string
   gets the cookie and is redirected to the same path without the token.
4. **Page token.** A request to a route that exists, with a method other than `GET`, `HEAD`
   or `OPTIONS`, must carry the page token in the `X-Keymaker-Csrf` header. A request no
   route accepts is left to the router, which answers 404 or 405 without running a handler.
5. **Router and handler.**

| Route | Purpose |
| --- | --- |
| `GET /healthz` | Fixed `ok` body for probes. Discloses no version, configuration or state. The image's `HEALTHCHECK` asks it through `keymaker healthcheck`, which reads no configuration and dials the loopback. |
| `GET /api/session` | Page token, endpoint, version, whether the address lookup is enabled, and the link that issues a management key. |
| `GET /api/inventory` | Every credential with its application, findings and revocation offer, plus summary counts. |
| `GET /api/applications` | Every application of the account with how many credentials point at it, so the interface can show those holding none. |
| `DELETE /api/applications/{id}` | Deletes an application that holds no credential. |
| `POST /api/applications/keyless/deletions` | Deletes every application holding no credential. The request carries no list. |
| `GET /api/catalogue` | The route catalogue and whether it is live or the embedded snapshot. |
| `DELETE /api/credentials/{id}` | Revokes one credential. |
| `POST /api/credentials/inactive/revocations` | Revokes every expired or refused credential. The request carries no list. |
| `POST /api/credentials/current/retirement` | Ends the credential in use, as a way out. The request names no credential. |
| `POST /api/credentials/{id}/addresses/preview` | Runs every check on a list of allowed addresses and returns it as it would be stored, without writing it. |
| `PUT /api/credentials/{id}/addresses` | Runs the same checks again and replaces the allowed addresses of one credential. |
| `GET /api/address` | The public address of the process, when the lookup is enabled. |
| `POST /api/handoff` | Validates a set of access rules and returns the `createToken` link that carries them. |
| `GET /` | The embedded interface. |

JSON errors carry a stable `code` and an English sentence. The interface words the code in the
reader's language; the sentence is only a fallback.

## OVHcloud API usage

The backend calls a closed set of endpoints. The route of each call is built by the method
that makes it; no request parameter ever becomes a URL.

A signed read that fails before any answer was received, a dropped connection included, is
tried once more after half a second. An answer is final, a refusal included, and a write is
never repeated, since it may have reached the API even when its answer was lost.

The one answer that is not final is `429 Too Many Requests`: the API did not carry the call
out. A transport under the SDK waits as long as `Retry-After` asks, a second when it names no
delay and never more than ten, and the call is then sent again, signed anew, up to four times
in all. Writes are sent again too, since a call refused for its rate did nothing.

| Method | Route | Used for |
| --- | --- | --- |
| `GET` | `/auth/currentCredential` | Identifying the credential Keymaker authenticates with |
| `GET` | `/auth/time` | Clock synchronisation, handled by `go-ovh` |
| `POST` | `/auth/logout` | Expiring the credential in use, as the way out of a key without the delete rule |
| `GET` | `/me/api/credential` | Listing credential identifiers |
| `GET` | `/me/api/credential/{id}` | Reading one credential |
| `GET` | `/me/api/application` | Listing the applications of the account, including those no credential points at |
| `GET` | `/me/api/application/{id}` | Reading an application the account owns |
| `GET` | `/me/api/credential/{id}/application` | Reading an application the account does not own, such as the OVHcloud API console |
| `DELETE` | `/me/api/credential/{id}` | Revoking a credential |
| `PUT` | `/me/api/credential/{id}` | Changing the addresses a credential accepts, with a body holding `allowedIPs` alone |
| `DELETE` | `/me/api/application/{id}` | Deleting an application that holds no credential |
| `GET` | `/1.0/`, `/v2/` and the `*.json` schemas they list | Building the route catalogue, without authentication |

Accepted endpoints are `ovh-eu`, `ovh-ca` and `ovh-us`. The Kimsufi and SoYouStart entries of
the `go-ovh` table resolve to hosts on their own domains, `kimsufi.com` and `soyoustart.com`, and
are refused.

The management key needs these rules, declared in `ovh.ManagementRules`. A test ties every rule,
`ovh.AddressRule` included, to a call the client makes, and every call under `/me` to a rule.

```text
GET    /me/api/credential
GET    /me/api/credential/*
GET    /me/api/application
GET    /me/api/application/*
DELETE /me/api/credential/*
DELETE /me/api/application/*     optional: without it, revocation is disabled
```

`DELETE /me/api/credential/*`, `GET /me/api/application` and `DELETE /me/api/application/*` are
optional: without them the affected screen says which rule is missing instead of showing a
refused call.

`PUT /me/api/credential/*`, declared as `ovh.AddressRule`, is a seventh rule the tool can use and
does not ask for. It changes the addresses any key accepts, which can widen the reach of any key,
so the audit reports a key holding it as able to change access to the account. The link that
issues a management key leaves it out, so that a new key does not carry that finding unasked.
`ovh.UsableRules` adds it to the six, and is what the credential in use is compared with: a key
holding it is not told it holds more than it needs. Without it, the address editor is shown out
of reach with the reason and a link that asks for it.

Some constraints of the API shape the interface:

- The access rules of a credential cannot be changed after it is issued, hence replacement
  instead of editing.
- The `createToken` page accepts access rules in its query string, but not the name, the
  description, the validity or the allowed addresses. The reader fills those in on that page,
  and a replacement lists the addresses of the replaced key so they can be typed again.
- In the body of `PUT /me/api/credential/{id}`, only `allowedIPs` is accepted; any other field
  is refused as unknown. The API refuses a bare address, clears host bits, keeps repeated blocks
  and accepts `0.0.0.0/0`. `null` and an empty list both lift the restriction. A change takes
  effect within seconds, and a call refused for its address gets the same answer as a missing
  rule.
- An access rule cannot carry a named parameter. `/domain/zone/{zoneName}` becomes
  `/domain/zone/*`, which covers every zone. The substitution is done by the backend and shown
  in the interface.

### Inventory

The provider lists identifiers, then reads each credential with at most eight calls in flight.
A credential that disappears in between was revoked meanwhile and is dropped. A credential that
cannot be read for another reason is left out, and the inventory reports how many are missing;
a refused call fails the whole listing, because it means the management key lacks a rule.

Applications are read once each, also in parallel. When the application route answers 404,
the credential route is tried and the application is marked external.

When both routes answer 404, the application was deleted. Tried on a real account, deleting an
application stops its credentials within seconds, but `GET /me/api/credential/{id}` keeps returning
them with the status they had, `validated` included, until they reach their expiry; the
credential route then says the application "doesn't exist anymore". Such a credential is marked,
kept out of the audit like an expired one, and offered for revocation, which the API accepts.
Any other failure of the two routes leaves the application unread rather than deleted, since a
credential read as dead is one the reader may revoke.

The report is built by the browser from the inventory it already holds, and saved as a file
by the reader; the backend has no route for it and writes nothing. It covers every key
whatever the filters, with its findings, and the applications left without a key. It holds
no application key, secret or consumer key. In the CSV form, a cell starting with `=`, `+`,
`-`, `@`, a tab or a carriage return is prefixed with `'`, so that a spreadsheet does not
read it as a formula.

### Applications without a key

Revoking a credential leaves its application behind, and an application is a key and a secret
under which a new credential can be requested; that request is only usable once the account
holder validates it on the OVHcloud page. The credential routes never name an application no
credential points at, so the listing is the only way to see one. The interface reads it after
the inventory, counts the credentials of each application from the same listing the inventory
shows, and names the ones holding none.

Deleting one is offered for those only. `DELETE /me/api/application/{id}` revokes every
credential of the application along with it, which would cut a working access, so the provider
counts them against the API at the moment of the call rather than trusting what the screen
showed, and refuses an application still holding one.

When some credentials could not be read, any application that looks empty may hold one of them.
No application is then shown as keyless, and both deletions are refused until every credential
can be read.

Deleting all of them at once takes the same path, once per application. The request carries no
list: the set is selected on the server from the listing and the inventory, as the credential
sweep selects its keys, so nothing reaching the endpoint can name an application of its own.
The credentials are listed once for the whole set and the identity read once, while the guard
and the rule check stay per application. One refusal does not end the pass, and the response
names what was deleted and what was refused, with a code for each refusal.

### Revocation

Every revocation checks the identity of the credential in use against the API and refuses to
revoke it. A single revocation reads that identity for the call itself. A sweep reads it once
at the start of the request and applies the same guard to each key. The sweep selects expired
and refused keys from what the API answers; the browser never names the keys. A key whose
application was deleted is left out of it, though it opens nothing either: that state is read
from two failed calls rather than from a status, and it is revoked one at a time, behind its
typed identifier. Whether the
management key holds a delete rule for a credential is computed from its rules, so the
interface can disable the action instead of offering one that would be refused.

The credential in use has one way out, apart from that guard: ending it on purpose, for someone
done with the tool. The request names no credential; the provider ends the one it
authenticates with. It deletes it when its rules allow, which leaves only its application
behind, and otherwise calls `POST /auth/logout`, which needs no rule and expires it. It never
deletes the application instead: tried on a real account, that stops the key but leaves it
listed as validated, a key that reads as live and opens nothing. Afterwards the interface makes
no further call and says what is left of the key.

### Addresses

The address editor sends the list as typed, one entry per line. The backend puts it in the form
the API stores it in: a bare address becomes a single-host block, host bits are cleared, and a
repeated block is kept once. It refuses an entry that is not an address or a block, a block of
length zero, which restricts nothing, and more than 64 blocks. The interface shows the result and
asks for confirmation; saving takes the same path again rather than trusting the preview, since
the key or the address of the process may have changed in between. Only a validated credential
is edited.

The credential in use gets one more check. Tried on a real account, a key restricted away from
its own address is locked out for good: it can make no call at all, not even the one that would
undo the change, nor log itself out. So a list for the credential in use must cover the address
the process is seen from, looked up at that moment. The OVHcloud API hosts answer over IPv4 only,
like the lookup, so both see the same address as long as they leave the same way. With the
lookup switched off the credential in use is not restricted from here, which the inventory says
beforehand; lifting its restriction stays possible, since an empty list cannot lock it out. The
identity is read from the API for each request, as for a revocation, and a request that cannot
read it writes nothing.

### Route catalogue

At startup, the index of each version of the API, `/1.0/` and `/v2/`, and every schema they
list are fetched with at most eight schemas in flight. A refresh is all or nothing: a document
that fails to load, whichever version it belongs to, discards the whole attempt, because a
missing route would read as a route the API does not offer. A failed refresh is retried after
10 seconds, 30 seconds, 1 minute, then every 5 minutes. Until one succeeds, the snapshot of
the configured region embedded in the binary is served, and the interface shows its date. A
request that arrives before the first refresh finishes waits for it at most 15 seconds.

The two versions make a single catalogue, because an access rule names no version. Tried on a
real account on 2027-01-02, `GET /iam/policy` opened `/v2/iam/policy`, `GET /dedicated/server`
opened the route of both versions, and rules written with `/v2`, `/v1` or `/1.0` in front were
recorded and opened nothing. A route therefore carries the versions that publish it, which the
explorer shows as a tag, and the rule it offers never does. A route both versions publish is one
entry: it keeps the description of the first version, and an operation is deprecated only when
both say so.

### Audit

`internal/audit` inspects validated credentials and those awaiting validation; an expired or
refused key grants nothing and belongs to no band, and neither does a key whose application was
deleted, whatever status the API still gives it.

A credential awaiting validation grants nothing either, until the account holder validates it
on the OVHcloud page. It is examined because that click is one step away and belongs to them:
what the key would be allowed to do is reported, while the checks that read its use are
skipped, since it could not have been used.

| Finding | Raised when | Severity |
| --- | --- | --- |
| `broad-access` | A rule has a wildcard whose fixed part is `/` or `/me` | risk |
| `account-control` | A narrower rule can change access to the account, see below | risk |
| `billing-access` | A narrower rule reaches billing, orders or payment means, see below | caution |
| `no-ip-restriction` | No allowed address, or a block of length zero such as `0.0.0.0/0` | caution |
| `no-expiry` | No expiration date | caution |
| `expires-soon` | Expires within 7 days, the management key included | caution |
| `never-used` | Never used and created more than 30 days ago | caution |
| `dormant` | Last used more than 180 days ago | caution |
| `no-description` | The application has no description | note |
| `support-issued` | The API marks the credential as created by the provider's support team | caution |
| `pending-validation` | The credential was never validated and opens nothing yet | caution |
| `same-as-another` | Another examined credential of the same application carries the same rules and addresses | caution |
| `wider-than-needed` | The credential in use holds a rule outside `ovh.ManagementRules` | caution |

Every finding but the last is read from one credential. `same-as-another` takes the whole
listing, since neither of two interchangeable keys can tell on its own, so `audit.Twins` is
called once over the set and the HTTP layer attaches the finding to each key it names.
`wider-than-needed` is attached the same way, to the credential in use only, after
`audit.Surplus` compares its rules with `ovh.ManagementRules`. The comparison is by rule and
not by reach: `GET /me/api/*` is surplus even though it covers what the tool needs, since the
remedy is the same, a key issued with the needed rules and nothing else, and the response
names each surplus rule so the reader knows what to leave out.

`audit.SensitiveBranches` lists the parts of the account a narrow rule can still reach at a
cost, each with the methods that make it so. The first group manages access to the account: IAM
users and tokens, IAM policies with the groups and resources they name, OAuth2 clients,
sub-account consumer keys, the addresses other keys accept, two-factor authentication and login
restrictions, password and email changes, SSH keys. Every write counts there, since a method
cannot tell granting from removing, with one exception: revoking API credentials is left out on
purpose, because that is what the management key itself does. The second group is billing,
costs, orders and payment means, where reading already counts. A test holds every entry against
the embedded route catalogue, so that a misspelt path cannot silently protect nothing.

The explorer marks the same operations and warns about the same selection, from the list the
session serves rather than from a copy in the interface.

## Security model

### Access

- The access token is 32 random bytes, generated at every start and compared in constant time.
  It is logged once, in the startup address.
- The session cookie `keymaker_session` holds that token, with `HttpOnly` and
  `SameSite=Strict`. It has no `Secure` attribute, because the interface is served over plain
  HTTP on loopback.
- The page token is a second random value, served by `GET /api/session` and required in the
  `X-Keymaker-Csrf` header on every mutation. Another origin cannot read it, which also covers
  another local service on `127.0.0.1`: a browser treats it as the same site and would send the
  cookie.
- The binary listens on `127.0.0.1:8080` by default. The container image sets
  `KEYMAKER_ADDR=0.0.0.0:8080`, because loopback inside a network namespace is unreachable
  through a published port; the host-side mapping on `127.0.0.1` is then the boundary. Any
  address other than loopback logs a warning at startup.
- Server timeouts: 5 seconds to read headers, 15 seconds to read a request, 60 seconds to write
  a response, 60 seconds idle. An API response gets its 60 seconds from the moment it is ready,
  so a long bulk revocation still reports what it did.

### Browser

- The content security policy is
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:;
  connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`.
- Alpine.js is the CSP build, which evaluates no expression strings. `internal/web` tests
  refuse a directive holding an expression, and any asset loaded from outside the binary.
- Links to OVHcloud open with `rel="noopener noreferrer"`.

### Logs

- Logs are `slog` text lines on standard error. Nothing is written elsewhere.
- The application secret and the consumer key are replaced by `[redacted]` in every message,
  attribute and group, by the handler itself. Types holding a secret have no `String` or
  `MarshalJSON` method, and `forbidigo` rejects `fmt.Print`, so nothing bypasses the handler.
  The HTTP server's own error log goes through the same handler.
- Revocations and address changes are logged at info level with the credential identifier,
  failures at warn or error level. There is no separate or persistent audit log: collecting the
  process output is left to whoever runs it.

### Outbound connections

- The OVHcloud API host of the configured endpoint.
- `https://api.ipify.org`, only when the reader asks for the public address or restricts the
  credential in use, with a 5-second timeout, a 64-byte answer limit and a strict address
  parse. `KEYMAKER_IP_LOOKUP=off` removes the ability. The destination is a constant, not a
  setting.
- A redirect is never followed, on either, so an answer cannot add a host to this list.

The `keymaker healthcheck` command, which the image runs as its `HEALTHCHECK`, makes one more
call, to `/healthz` on the loopback of the address it listens on. It never leaves the container.

### What Keymaker never does

- Store anything on disk, including the configuration it was given.
- Receive, display or log the values of a key it helps create.
- Revoke the credential it authenticates with, except when asked to, through its way out.
- Revoke a set of keys named by the browser.
- Restrict the credential it authenticates with to a list that leaves out the address it is
  seen from.
- Change anything about a key but its allowed addresses.
- Call a URL taken from a request.
- Load a script, a style, a font or an image from outside the binary.
- Send telemetry.
