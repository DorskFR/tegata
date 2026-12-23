import type {
	AuthenticationResponseJSON,
	CreationOptionsJSON,
	RegistrationResponseJSON,
	RequestOptionsJSON
} from '@dorsk/kagi';
import type { App, Config, Created, Device, EnrollInfo, Passkey, Session } from './api-types';
import { m } from './paraglide/messages.js';

export type {
	App,
	Cert,
	CertState,
	Config,
	Created,
	Device,
	DeviceStatus,
	EnrollInfo,
	Enrollment,
	LastSeen,
	Passkey,
	Session
} from './api-types';

export type AppAccess = { groups: string[] };

export class ApiError extends Error {
	constructor(
		public readonly status: number,
		message: string,
		/** The change would shut this browser out of tegata; resend with `confirm_lockout`. */
		public readonly lockout = false
	) {
		super(message);
		this.name = 'ApiError';
	}
}

export async function parseError(res: Response): Promise<ApiError> {
	const fallback = res.statusText || m.api_request_failed({ status: res.status });
	const text = await res.text().catch(() => '');
	if (!text) return new ApiError(res.status, fallback);
	const body = tryJson(text);
	if (body && typeof body.error === 'string' && body.error) {
		return new ApiError(res.status, body.error, body.lockout === true);
	}
	return new ApiError(res.status, fallback);
}

function tryJson(text: string): { error?: unknown; lockout?: unknown } | null {
	try {
		const v: unknown = JSON.parse(text);
		return v && typeof v === 'object' ? (v as { error?: unknown; lockout?: unknown }) : null;
	} catch {
		return null;
	}
}

type Method = 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';

async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
	const init: RequestInit = { method, credentials: 'same-origin', headers: {} };
	if (method !== 'GET') {
		init.headers = { 'Content-Type': 'application/json' };
		init.body = JSON.stringify(body ?? {});
	}
	const res = await fetch(path, init);
	if (!res.ok) throw await parseError(res);
	if (res.status === 204 || res.headers.get('content-length') === '0') return undefined as T;
	return (await res.json()) as T;
}

export const api = {
	session: () => request<Session>('GET', '/api/session'),
	version: () => request<{ version: string }>('GET', '/version'),
	auth: {
		registerStart: (name: string, setup_token?: string) =>
			request<CreationOptionsJSON>('POST', '/api/auth/register/start', {
				name,
				...(setup_token ? { setup_token } : {})
			}),
		registerFinish: (credential: RegistrationResponseJSON) =>
			request<void>('POST', '/api/auth/register/finish', { credential }),
		loginStart: () => request<RequestOptionsJSON>('POST', '/api/auth/login/start', {}),
		loginFinish: (credential: AuthenticationResponseJSON) =>
			request<void>('POST', '/api/auth/login/finish', credential),
		logout: () => request<void>('POST', '/api/auth/logout')
	},
	passkeys: {
		list: () => request<Passkey[]>('GET', '/api/passkeys'),
		remove: (id: string) => request<void>('DELETE', `/api/passkeys/${encodeURIComponent(id)}`)
	},
	devices: {
		list: () => request<Device[]>('GET', '/api/devices'),
		create: (body: { name: string; owner: string; groups?: string[]; validity_days: number }) =>
			request<Created>('POST', '/api/devices', body),
		setGroups: (id: string, groups: string[], confirm_lockout = false) =>
			request<Device>('PATCH', `/api/devices/${encodeURIComponent(id)}`, {
				groups,
				confirm_lockout
			}),
		rotate: (id: string, validity_days?: number) =>
			request<Created>(
				'POST',
				`/api/devices/${encodeURIComponent(id)}/rotate`,
				validity_days === undefined ? {} : { validity_days }
			),
		newEnrollment: (id: string) =>
			request<Created>('POST', `/api/devices/${encodeURIComponent(id)}/enrollment`),
		revoke: (id: string) =>
			request<Device>('POST', `/api/devices/${encodeURIComponent(id)}/revoke`),
		remove: (id: string) => request<void>('DELETE', `/api/devices/${encodeURIComponent(id)}`)
	},
	apps: {
		list: () => request<App[]>('GET', '/api/apps'),
		create: (host: string) => request<App>('POST', '/api/apps', { host }),
		update: (host: string, access: AppAccess, confirm_lockout = false) =>
			request<App>('PUT', `/api/apps/${encodeURIComponent(host)}`, {
				...access,
				confirm_lockout
			}),
		updateMany: (hosts: string[], access: AppAccess, confirm_lockout = false) =>
			request<App[]>('PUT', '/api/apps', { hosts, ...access, confirm_lockout }),
		remove: (host: string) => request<void>('DELETE', `/api/apps/${encodeURIComponent(host)}`)
	},
	groups: () => request<string[]>('GET', '/api/groups'),
	config: () => request<Config>('GET', '/api/config'),
	enroll: (token: string) => request<EnrollInfo>('GET', `/api/enroll/${encodeURIComponent(token)}`)
};

export function enrollFileUrl(token: string, kind: 'mobileconfig' | 'p12'): string {
	const file = kind === 'mobileconfig' ? 'profile.mobileconfig' : 'device.p12';
	return `/enroll/${encodeURIComponent(token)}/${file}`;
}
