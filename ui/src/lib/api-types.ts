// Generated from the Rust structs: UPDATE_BINDINGS=1 cargo test bindings

export type Session = { authenticated: boolean, 
/**
 * The name of the passkey that opened this session, `None` before sign-in.
 */
passkey: string | null, setup_required: boolean, rp_name: string, feedback_url: string | null, };

export type Passkey = { id: string, name: string, created_at: string, last_used_at: string | null, };

export type DeviceStatus = "pending" | "active" | "expiring" | "expired" | "revoked";

export type CertState = "pending" | "active" | "superseded" | "revoked" | "expired";

export type Cert = { serial: string, fingerprint_sha256: string, not_before: string, not_after: string, state: CertState, enrolled_at: string | null, revoked_at: string | null, enrollment_expires_at: string | null, 
/**
 * Revoked here, but the CA has not confirmed it, so it is not on the CRL yet.
 */
revocation_pending: boolean, };

export type LastSeen = { at: string, ip: string | null, user_agent: string | null, };

export type Device = { id: string, name: string, owner: string, groups: Array<string>, created_at: string, status: DeviceStatus, cert: Cert | null, rotation: Cert | null, history: Array<Cert>, last_seen: LastSeen | null, 
/**
 * In use but not seen for the configured number of days.
 */
stale: boolean, };

export type Enrollment = { 
/**
 * The certificate this link installs.
 */
serial: string, url: string, password: string, expires_at: string, };

export type Created = { device: Device, enrollment: Enrollment, };

export type ThisDevice = { name: string, groups: Array<string>, } | { name: null, };

export type ValidityDays = { default: number, max: number, presets: Array<number>, };

export type Config = { own_host: string | null, 
/**
 * `None` without a gateway in front.
 */
this_device: ThisDevice | null, validity_days: ValidityDays, expiring_days: number, stale_days: number, enrollment_minutes: number, ca_subject: string, ca_not_after: string, };

export type EnrollInfo = { device_name: string, expires_at: string, };

export type App = { host: string, groups: Array<string>, first_seen: string | null, last_seen: string | null, 
/**
 * Service identities that list this host, and so reach it whatever its groups.
 */
identities: Array<string>, };
