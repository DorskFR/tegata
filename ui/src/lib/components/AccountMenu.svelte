<script lang="ts">
	import { Avatar, Icon, Menu, type MenuItem, Spinner, Text } from '@dorsk/tsumikit';
	import { m } from '#paraglide/messages.js';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let {
		passkey,
		signingOut,
		onsignout
	}: { passkey: string | null; signingOut: boolean; onsignout: () => void } = $props();

	const uid = $props.id();
	const row = { style: 'min-height: var(--touch-target)' };

	const name = $derived(passkey ?? m.account_unnamed());

	const items = $derived<MenuItem[]>([
		{ id: 'who', label: name, control: who },
		{
			id: 'passkeys',
			label: m.nav_passkeys(),
			icon: 'key-round',
			onselect: () => goto(resolve('/(app)/passkeys')),
			attrs: { ...row, 'aria-describedby': `${uid}-who` }
		},
		{
			id: 'sign-out',
			label: m.account_sign_out(),
			icon: 'log-out',
			disabled: signingOut,
			onselect: onsignout,
			attrs: row
		}
	]);
</script>

{#snippet who()}
	<div class="who" id="{uid}-who">
		<Text size="sm" weight="medium" truncate>{name}</Text>
		<Text size="xs" tone="muted" truncate>
			{passkey ? m.account_signed_in_with() : m.account_signed_in()}
		</Text>
	</div>
{/snippet}

<Menu
	label={m.account_label({ name })}
	{items}
	placement="bottom-end"
	style="min-width: var(--touch-target); min-height: var(--touch-target);"
	panelStyle="min-width: 13rem; max-width: min(20rem, calc(100vw - 2 * var(--sp-3)));"
	data-testid="account"
>
	{#snippet trigger()}
		<span class="face">
			<Avatar {name} size="sm" decorative />
			<Text size="sm" truncate class="name">{name}</Text>
			{#if signingOut}
				<Spinner label={m.account_signing_out()} />
			{:else}
				<Icon name="chevron-down" size={14} />
			{/if}
		</span>
	{/snippet}
</Menu>

<style>
	.face {
		display: inline-flex;
		align-items: center;
		gap: var(--sp-1);
		min-inline-size: 0;
	}
	.face :global(.name) {
		max-inline-size: 12rem;
	}
	.who {
		display: flex;
		flex-direction: column;
		min-inline-size: 0;
	}
	@media (max-width: 39.999rem) {
		.face :global(.name) {
			display: none;
		}
	}
</style>
