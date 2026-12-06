<script lang="ts">
	import { ConfirmModal } from '@dorsk/tsumikit';
	import { m } from '#paraglide/messages.js';

	let {
		pending = $bindable(null)
	}: {
		pending?: { message: string; apply: () => Promise<void> } | null;
	} = $props();

	let busy = $state(false);

	async function confirm() {
		if (!pending) return;
		busy = true;
		try {
			await pending.apply();
			pending = null;
		} finally {
			busy = false;
		}
	}
</script>

<ConfirmModal
	open={pending !== null}
	title={m.lockout_title()}
	message={m.lockout_message({ message: pending?.message ?? '' })}
	tone="danger"
	confirmLabel={m.lockout_confirm()}
	{busy}
	onconfirm={confirm}
	oncancel={() => (pending = null)}
/>
