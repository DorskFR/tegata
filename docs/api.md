# HTTP API

All JSON. Timestamps are RFC 3339 strings. The admin API (`/api/*` except
`/api/session`, `/api/auth/*` and `/api/enroll/*`) needs a session cookie set by a
passkey login. Mutating requests must send `Content-Type: application/json` and an
`Origin` matching the configured public URL.

Errors: non-2xx with `{ "error": "<message>" }`. A request with a session cookie gets `503`
while the stored state is too old to decide on (`TEGATA_MAX_STATE_AGE_SECONDS`).

## Session and passkeys

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/session` | | `Session` |
| POST | `/api/auth/register/start` | `{ "name": string, "setup_token"?: string }` | `{ "publicKey": PublicKeyCredentialCreationOptionsJSON }` |
| POST | `/api/auth/register/finish` | `{ "credential": RegistrationResponseJSON }` (the name given at the start is kept) | `204` |
| POST | `/api/auth/login/start` | `{}` | `{ "publicKey": PublicKeyCredentialRequestOptionsJSON }` |
| POST | `/api/auth/login/finish` | `AuthenticationResponseJSON` (from `credential.toJSON()`) | `204`, sets cookie |
| POST | `/api/auth/logout` | | `204`; `503` when the session could not be ended, which keeps the cookie |
| GET | `/api/passkeys` | | `Passkey[]` |
| DELETE | `/api/passkeys/{id}` | | `204` (refused for the last passkey or a sign-in older than 5 minutes) |

Registration without a session is only allowed while no passkey exists, and needs the
setup token printed in the server log at startup. A successful first registration also
logs the browser in. Otherwise adding or removing a passkey needs a sign-in less than 5
minutes old.

The ceremony runs on [kagi](https://github.com/DorskFR/kagi): the options are WebAuthn
JSON for `createPasskey` / `getPasskey` from `@dorsk/kagi`, whose answers are the
credentials sent back. The ceremony itself stays on the server, in the shared state behind
an HttpOnly cookie, for 5 minutes, so any replica can finish it.

Each client address (an IPv6 /64 counts as one) holds at most 20 open ceremonies, 256 in
all, and
10 failed sign-ins or setup tokens within 15 minutes block that address for the rest of
the window. Other addresses are never affected.

```ts
type Session = {
  authenticated: boolean;
  passkey: string | null; // name of the passkey that opened this session
  setup_required: boolean;
  rp_name: string;
  feedback_url: string | null; // TEGATA_FEEDBACK_URL
};
type Passkey = { id: string; name: string; created_at: string; last_used_at: string | null };
```

## Devices

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/devices` | | `Device[]` |
| POST | `/api/devices` | `{ "name": string, "owner": string, "groups"?: string[], "validity_days": number }` | `Created` |
| PATCH | `/api/devices/{id}` | `{ "groups": string[], "confirm_lockout"?: boolean }` | `Device` |
| POST | `/api/devices/{id}/rotate` | `{ "validity_days"?: number }` | `Created` |
| POST | `/api/devices/{id}/enrollment` | | `Created` (new link + password for a still-pending cert) |
| POST | `/api/devices/{id}/revoke` | | `Device` |
| DELETE | `/api/devices/{id}` | | `204`; `409` while a cert is active or pending, or while `revocation_pending` |
| GET | `/api/config` | | `Config` |

```ts
type DeviceStatus = 'pending' | 'active' | 'expiring' | 'expired' | 'revoked';
type CertState = 'pending' | 'active' | 'superseded' | 'revoked' | 'expired';
type Cert = {
  serial: string;
  fingerprint_sha256: string;
  not_before: string;
  not_after: string;
  state: CertState;
  enrolled_at: string | null;
  revoked_at: string | null;
  enrollment_expires_at: string | null;
  revocation_pending: boolean;  // revoked, but the CA has not confirmed it: not on the CRL yet
};
type Device = {
  id: string;
  name: string;
  owner: string;
  groups: string[];         // lowercase, sorted; letters, digits, - and _

  created_at: string;
  status: DeviceStatus;
  cert: Cert | null;        // the cert currently in use
  rotation: Cert | null;    // a replacement waiting to be installed
  history: Cert[];          // older certs, newest first
  last_seen: { at: string; ip: string | null; user_agent: string | null } | null;
  stale: boolean;           // in use, but not seen for `stale_days` (since install if never)
};
type Created = {
  device: Device;
  enrollment: { serial: string; url: string; password: string; expires_at: string };
};
type Config = {
  validity_days: { default: number; max: number; presets: number[] };
  expiring_days: number;
  stale_days: number;       // 0 when the stale flag is off
  enrollment_minutes: number;
  ca_subject: string;
  ca_not_after: string;     // the longest preset ends here
  own_host: string | null;  // tegata's own hostname, from the public URL
  // The certificate behind this request: null without a gateway, name null when tegata
  // did not issue it.
  this_device: { name: string; groups: string[] } | { name: null } | null;
};
```

`expiring` means active with fewer than `expiring_days` left. Rotation issues a new
cert; the old one is revoked automatically the first time the new one is downloaded.

## Apps

Apps are hostnames behind the gateway. tegata learns them from `/authz` traffic, or
they can be added by hand. Only devices sharing one of an app's `groups` pass; a new app
has none and admits nobody. Certificates tegata did not issue (allowed with
`TEGATA_AUTHZ_ALLOW_UNKNOWN`) only pass apps open to `everyone`.
[Service identities](deployment.md#service-identities) pass the hosts they declare.

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api/apps` | | `App[]`, sorted by host |
| POST | `/api/apps` | `{ "host": string }` | `201 App` |
| PUT | `/api/apps` | `{ "hosts": string[], "groups": string[], "confirm_lockout"?: boolean }` | `App[]`, every host changed in one write |
| PUT | `/api/apps/{host}` | `{ "groups": string[], "confirm_lockout"?: boolean }` | `App` (no groups closes it) |
| DELETE | `/api/apps/{host}` | | `204` (comes back if traffic continues) |
| GET | `/api/groups` | | `string[]`, every group used by a device or an app |

tegata identifies the caller's certificate from the gateway's `x-forwarded-client-cert`.
A change to an app rule or to a device's groups that would newly stop that certificate
from reaching tegata's own host answers `409 { "error": string, "lockout": true }` and
changes nothing; resend it with `"confirm_lockout": true` to apply it anyway.

```ts
type App = {
  host: string;
  groups: string[];
  first_seen: string | null;
  last_seen: string | null;
  identities: string[];     // service identities that list this host
};
```

## Enrollment (public, no session)

The enrollment URL is `/enroll/{token}`, a page of the UI.

| Method | Path | Response |
|---|---|---|
| GET | `/api/enroll/{token}` | `{ "device_name": string, "expires_at": string }` or `404` |
| GET | `/enroll/{token}/profile.mobileconfig` | Apple configuration profile (consumes the token) |
| GET | `/enroll/{token}/device.p12` | PKCS#12 bundle (consumes the token) |

The password protecting both files is only shown on the admin screen that created the
link. A token works for one download and expires after `enrollment_minutes`.
`HEAD` on a download answers `405` and leaves the token valid. When the storage takes the write but
its answer is lost, the same request retries and usually still delivers the file, and a later request
with the token gets `404`. It does not deliver the file when the client or a proxy gives up first, or
when every retry fails within the request deadline. The token may then be used up and need replacing,
if a write had already landed; it stays valid when the storage never took one, such as a dead store.

These three routes take 60 requests a minute per client network (an IPv6 /64) and replica; above that
they answer `429` with `Retry-After`, and the link stays valid. Request bodies are limited to 64 KiB on
the whole port.

## Other

| Method | Path | Response |
|---|---|---|
| GET | `/ca.crt` | CA certificate, PEM |
| GET | `/crl.pem` | current CRL, PEM |
| GET | `/healthz` | `ok`; `503` while the state is too old to decide on |
| GET | `/version` | `{"version":"0.13.0"}` |
| any | `/authz/*` | Envoy ext_authz check on the separate `TEGATA_AUTHZ_LISTEN` port (default `:8081`): `200` for an active device cert, `403` otherwise |
