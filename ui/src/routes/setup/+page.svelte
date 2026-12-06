<script lang="ts">
	import { Button, Card, Field, Heading, Input, Text } from '@dorsk/tsumikit';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { passkeysSupported, registerPasskey } from '#lib/passkeys';
	import { m } from '#paraglide/messages.js';

	let token = $state('');
	let name = $state('');
	let busy = $state(false);
	let error = $state('');
	const supported = passkeysSupported();

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!token.trim() || !name.trim()) {
			error = m.setup_both_required();
			return;
		}
		busy = true;
		error = '';
		try {
			await registerPasskey(name.trim(), token.trim());
			await invalidateAll();
			await goto(resolve('/(app)'));
		} catch (err) {
			error = err instanceof Error ? err.message : m.setup_failed();
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>{m.setup_page_title()}</title>
</svelte:head>

<div class="center-card">
	<Card padding="lg">
		<form class="col" onsubmit={submit}>
			<div>
				<Heading level={1} size="xl">{m.setup_title()}</Heading>
				<Text as="p" tone="muted">
					{m.setup_intro()}
				</Text>
			</div>
			<Field label={m.setup_token_label()} for="setup-token">
				<Input id="setup-token" bind:value={token} mono autocomplete="off" required />
			</Field>
			<Field label={m.setup_name_label()} for="passkey-name" hint={m.common_passkey_name_hint()}>
				<Input
					id="passkey-name"
					bind:value={name}
					placeholder={m.common_passkey_name_placeholder()}
					autocomplete="off"
					required
				/>
			</Field>
			<Button variant="primary" size="lg" block type="submit" loading={busy} disabled={!supported}>
				{m.setup_register()}
			</Button>
			{#if !supported}
				<Text as="p" tone="danger" size="sm" role="alert">
					{m.common_passkeys_unsupported()}
				</Text>
			{:else if error}
				<Text as="p" tone="danger" size="sm" role="alert">{error}</Text>
			{/if}
		</form>
	</Card>
</div>

<style>
	.col {
		display: flex;
		flex-direction: column;
		gap: var(--sp-5);
	}
</style>
