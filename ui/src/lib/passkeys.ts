import { createPasskey, getPasskey, passkeyError, passkeysSupported } from '@dorsk/kagi';
import { ApiError, api } from './api';
import { m } from './paraglide/messages.js';

export { passkeysSupported };

async function ceremony<T>(run: () => Promise<T>, fallback: string): Promise<T> {
	if (!passkeysSupported()) throw new Error(m.passkey_unsupported());
	try {
		return await run();
	} catch (e) {
		if (e instanceof ApiError) throw e;
		throw new Error(passkeyError(e, fallback), { cause: e });
	}
}

export function loginWithPasskey(): Promise<void> {
	return ceremony(async () => {
		const credential = await getPasskey(await api.auth.loginStart());
		if (!credential) throw new Error(m.passkey_none_chosen());
		await api.auth.loginFinish(credential);
	}, m.passkey_sign_in_failed());
}

export function registerPasskey(name: string, setupToken?: string): Promise<void> {
	return ceremony(async () => {
		const credential = await createPasskey(await api.auth.registerStart(name, setupToken));
		await api.auth.registerFinish(credential);
	}, m.passkey_add_failed());
}
