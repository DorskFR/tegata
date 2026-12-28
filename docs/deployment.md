# Deployment

How to run tegata behind a gateway that checks client certificates. The examples use
OpenBao for the CA and Envoy Gateway on Kubernetes; anything that reads a PEM CA and CRL
can do the gateway part.

## Container

The image is built from [`deploy/Dockerfile`](../deploy/Dockerfile) and published to
`ghcr.io/dorskfr/tegata:<version>` on every `v*` tag. It runs as non-root, listens on
`8080` (admin and enrollment) and `8081` (`/authz`), and keeps the `local` backend's data
in `/data`.

On SIGTERM tegata keeps serving for `TEGATA_SHUTDOWN_DELAY_SECONDS` (default 5) so a
proxy calling `/authz` can drop the endpoint first.

## OpenBao

With `TEGATA_BACKEND=openbao` certificates come from an OpenBao PKI role (the CA key never
leaves OpenBao) and the state is one KV v2 secret written with check-and-set, so several
replicas can share it, passkey ceremonies included, so any replica can finish a ceremony
another started. The role tegata uses needs:

```hcl
path "<pki>/issue/<role>" { capabilities = ["create", "update"] }
path "<pki>/revoke"       { capabilities = ["create", "update"] }
path "<pki>/crl/rotate"   { capabilities = ["read"] }
path "<kv>/data/<path>"   { capabilities = ["create", "update", "read"] }
```

The PKI role should set `client_flag = true`, `server_flag = false` and
`allow_any_name = true`. Turn CRL `auto_rebuild` off: tegata rebuilds the CRL after every
revocation and on a timer (`TEGATA_CRL_REFRESH_MINUTES`), so keep the CRL `expiry`
comfortably longer than that.

Authenticate with `TEGATA_OPENBAO_TOKEN`, or with Kubernetes auth through
`TEGATA_OPENBAO_K8S_ROLE`. All OpenBao settings are in [configuration.md](configuration.md#backend).

## Envoy Gateway

Set `TEGATA_TRUST_CONFIGMAP=<namespace>/<name>` and reference that ConfigMap from the
listener's `ClientTrafficPolicy`:

```yaml
tls:
  clientValidation:
    mode: VerifyIfGiven            # new devices must reach /enroll without a certificate
    caCertificateRefs:
      - { kind: ConfigMap, name: tegata-trust }
    crl:
      refs:
        - { kind: ConfigMap, name: tegata-trust }
headers:
  xForwardedClientCert:
    mode: SanitizeSet
```

`VerifyIfGiven` lets connections without a certificate through TLS, so that new devices
can reach `/enroll/`, `/api/enroll/` and `/_app/`. Every other route must require one
itself, for example with a `SecurityPolicy` rule:

```yaml
authorization:
  defaultAction: Deny
  rules:
    - name: client-cert
      action: Allow
      cel: connection.mtls         # a verified client certificate was presented
```

Apps that never serve enrollment are simpler on their own listener with the default
`clientValidation` mode, which refuses connections without a certificate.

To enable last seen, app rules and instant revocation, add `extAuth` to the
`SecurityPolicy` of any route you protect:

```yaml
extAuth:
  failOpen: false                  # tegata down means refused, not allowed
  headersToExtAuth: [x-forwarded-client-cert, x-forwarded-for, user-agent]
  http:
    backendRefs: [{ name: tegata, namespace: <ns>, port: 8081 }]
    path: /authz
```

With `failOpen: true`, requests are let through whenever `/authz` errors or times out.
Only the CRL still applies then: app access rules, superseded certificates and
revocations the CA has not confirmed yet are not enforced. Without a certificate
requirement on the route, connections without any certificate get through too.

Port 8081 (`TEGATA_AUTHZ_LISTEN`) only serves `/authz`; keep it off public routes.
While migrating from another CA, `TEGATA_AUTHZ_ALLOW_UNKNOWN=true` lets certificates
tegata did not issue through.

## State in Postgres

With `TEGATA_STATE_STORE=postgres` the same document is one row in Postgres, still written with
compare-and-set. OpenBao keeps the CA. tegata reads the database password from OpenBao when it
opens a connection, so an OpenBao static role can rotate it without a restart, and open
connections go on while OpenBao is sealed. The connection is not encrypted: keep the database
inside a network you trust.

To move the state, with every replica on 0.17 or later and `TEGATA_STATE_COPY_SECRET` set:

1. Set the `TEGATA_POSTGRES_*` variables and roll out. Nothing moves yet.
2. Set `TEGATA_STATE_STORE=postgres` and roll out. The first new replica copies the state,
   marks it as moved in OpenBao and only then uses the copy in Postgres. Replicas of the
   previous rollout go on checking certificates and refuse changes until they are replaced.

The way back is the same with `TEGATA_STATE_STORE=openbao`: the newest state moves back. The
move can break off at any point and is finished by the next replica that starts.

If the database is lost, unset `TEGATA_POSTGRES_HOST`, set `TEGATA_STATE_STORE=openbao` and,
for one rollout, `TEGATA_STATE_FROM_COPY=true`: tegata takes every device, app rule and
revocation from the saved copy, but sessions and install links are gone. The document left in
OpenBao is not used, because it is from before the move and would admit devices revoked since.
If OpenBao says the old document was deleted there, delete its metadata first. Do this only
when no replica can reach the database any more, or a revocation made there
afterwards is lost: scale tegata to zero and stop the database first. Device owners are not in
the copy either.

If Postgres fails before the state has moved, new replicas refuse to start and the previous
ones stay. If those are gone too, set `TEGATA_STATE_STORE=openbao`: the state is still there.
After changing the address of the database, check that signing in works: once the state has
moved, a wrong address looks like an outage, and replicas run on the saved copy. For a first
installation start all replicas with the same `TEGATA_STATE_STORE`.

Before going back to a version older than 0.17, move the state back to OpenBao. Older versions
find no state in a document that was moved away and do not start.

## When the state store is away

Without its store tegata refuses every check after `TEGATA_MAX_STATE_AGE_SECONDS`, because
a revocation made on another replica could be missing. With
`TEGATA_STATE_COPY_SECRET=<ns>/<name>` it goes on instead, for up to
`TEGATA_MAX_OFFLINE_HOURS`:

- After every change tegata saves devices, app rules, passkeys (public keys) and the CA
  certificate to that Secret. Private keys, sessions and install links are never in it.
- A running replica keeps checking against what it knows, and reads the Secret every 10
  seconds, so a revocation made on a replica that still reaches the store arrives.
- A replica that starts without the store, or with OpenBao sealed, starts on the Secret.
- Signing in and every change need the store and answer 503 until it is back. If only one
  replica lost it, that one stays in the Service, so about half of these requests fail.
- A store that answers with a refusal or an unreadable state is not away: the replica does
  not start, as without the copy.
- After restoring an older state, from an OpenBao snapshot or a database backup, running
  replicas refuse it and log an error, because newer revocations could be missing. Check, then
  restart them to accept it.

Create the Secret empty and let tegata's service account reach only that one:

```yaml
apiVersion: v1
kind: Secret
metadata: { name: tegata-state-copy }
---
kind: Role
rules:
  - apiGroups: [""]
    resources: [secrets]
    resourceNames: [tegata-state-copy]
    verbs: [get, patch]
```

A checksum finds a damaged copy, but it is no signature: whoever may write this Secret can
admit a device while the store is away. Keep the OpenBao CRL `expiry` longer than
`TEGATA_MAX_OFFLINE_HOURS`, or the gateway refuses every certificate once the CRL runs out.

## Service identities

Bots and scripts that hold a certificate from another CA the gateway trusts can be
declared instead of enrolled, so they pass `/authz` without
`TEGATA_AUTHZ_ALLOW_UNKNOWN` and without a passkey. Point `TEGATA_SERVICE_IDENTITIES`
at a JSON file, typically a mounted ConfigMap:

```json
[
  { "name": "qa-bot", "fingerprint_sha256": "1b97…", "hosts": "unrestricted" },
  { "name": "artifact-uploader", "fingerprint_sha256": "5ae6…", "hosts": ["artifact.example.com"] }
]
```

- `fingerprint_sha256` is the SHA-256 of the DER certificate (`openssl x509 -noout
  -fingerprint -sha256`), colons optional. It pins one certificate: rotate it here.
- `hosts: "unrestricted"` passes every app open to the `everyone` group.
- A host list passes only those hosts, whatever their groups.

tegata re-reads the file every 5 seconds. A file that does not parse stops startup, and
on a reload it leaves the previous list in place. A certificate tegata issued always
wins over an identity with the same fingerprint.

## Per-app access

Every host seen on `/authz` shows up on the Apps page. The host is the check request's
`Host`, which Envoy sets from the original request; `X-Forwarded-Host` is ignored.
Allowed requests carry the device or identity name in `x-tegata-device`, with `%` and
every byte outside printable ASCII percent-encoded, and the device's groups in
`x-tegata-groups`, separated by commas: empty for a device without groups, a service identity
or an unknown certificate. A backend may trust either only when the gateway passes it on from
this answer and removes both from what clients send.

Access is denied by default: a device passes an app only when they share a group, and a
host tegata has not been told about, or a check without a host, is refused. New devices
are offered the `everyone` group; leave it out to keep a device to the apps you list.
Upgrading from 0.12 puts every device and every app that was open into `everyone` once,
so nothing changes until you edit the groups. tegata refuses a change that would lock the
current browser's certificate out of tegata itself unless you confirm it. The API is in [api.md](api.md#apps).
