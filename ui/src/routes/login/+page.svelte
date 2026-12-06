<script lang="ts">
	import { Button, Card, Heading, Text } from '@dorsk/tsumikit';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { loginWithPasskey, passkeysSupported } from '#lib/passkeys';
	import { m } from '#paraglide/messages.js';

	let busy = $state(false);
	let error = $state('');
	const supported = passkeysSupported();

	async function signIn() {
		busy = true;
		error = '';
		try {
			await loginWithPasskey();
			await invalidateAll();
			await goto(resolve('/(app)'));
		} catch (e) {
			error = e instanceof Error ? e.message : m.passkey_sign_in_failed();
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>{m.login_page_title()}</title>
</svelte:head>

<div class="center-card">
	<Card padding="lg">
		<div class="col">
			<div>
				<Heading level={1} size="xl">{m.login_title()}</Heading>
				<Text as="p" tone="muted">{m.login_intro()}</Text>
			</div>
			<Button
				variant="primary"
				size="lg"
				block
				onclick={signIn}
				loading={busy}
				disabled={!supported}
			>
				{m.login_button()}
			</Button>
			{#if !supported}
				<Text as="p" tone="danger" size="sm" role="alert">
					{m.common_passkeys_unsupported()}
				</Text>
			{:else if error}
				<Text as="p" tone="danger" size="sm" role="alert">{error}</Text>
			{/if}
		</div>
	</Card>
</div>

<style>
	.col {
		display: flex;
		flex-direction: column;
		gap: var(--sp-5);
	}
</style>
