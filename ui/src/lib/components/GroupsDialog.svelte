<script lang="ts">
	import { Button, Field, Modal } from '@dorsk/tsumikit';
	import type { Device } from '#lib/api';
	import { api } from '#lib/api';
	import { m } from '#paraglide/messages.js';
	import GroupsInput from './GroupsInput.svelte';

	let {
		open = $bindable(false),
		device,
		busy = false,
		onsubmit
	}: {
		open?: boolean;
		device: Device | null;
		busy?: boolean;
		onsubmit: (groups: string[]) => Promise<void>;
	} = $props();

	let groups = $state<string[]>([]);
	let suggestions = $state<string[]>([]);
	let error = $state('');
	let input = $state<GroupsInput | null>(null);

	$effect(() => {
		if (open) {
			groups = [...(device?.groups ?? [])];
			error = '';
			api.groups().then(
				(g) => (suggestions = g),
				() => (suggestions = [])
			);
		}
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!input?.flush()) return;
		error = '';
		try {
			await onsubmit(groups);
			open = false;
		} catch (err) {
			error = err instanceof Error ? err.message : m.common_something_went_wrong();
		}
	}
</script>

<Modal
	title={m.groups_dialog_title({ name: device?.name ?? m.common_device_fallback() })}
	bind:open
	{busy}
	size="sm"
>
	{#snippet body()}
		<form id="groups-form" class="form" onsubmit={submit}>
			<Field
				label={m.groups_dialog_label()}
				for="groups-input"
				hint={`${m.groups_dialog_hint()} ${m.groups_hint()}`}
			>
				<GroupsInput bind:this={input} id="groups-input" bind:value={groups} {suggestions} />
			</Field>
			{#if error}
				<p class="error" role="alert">{error}</p>
			{/if}
		</form>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => (open = false)} disabled={busy}
			>{m.common_cancel()}</Button
		>
		<Button variant="primary" type="submit" form="groups-form" loading={busy}
			>{m.common_save()}</Button
		>
	{/snippet}
</Modal>

<style>
	.form {
		display: flex;
		flex-direction: column;
		gap: var(--sp-4);
	}
	.error {
		margin: 0;
		color: var(--danger);
		font-size: var(--fs-sm);
	}
</style>
