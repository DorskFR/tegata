<script lang="ts">
	import { Button, Field, Modal, Text } from '@dorsk/tsumikit';
	import { api, type App, type AppAccess } from '#lib/api';
	import { m } from '#paraglide/messages.js';
	import GroupsInput from './GroupsInput.svelte';

	let {
		open = $bindable(false),
		apps,
		busy = false,
		onsubmit
	}: {
		open?: boolean;
		apps: App[];
		busy?: boolean;
		onsubmit: (access: AppAccess) => Promise<void>;
	} = $props();

	const title = $derived(
		apps.length === 1
			? m.app_access_title_one({ host: apps[0]?.host ?? '' })
			: m.app_access_title_many({ count: apps.length })
	);

	function sharedGroups(list: App[]): string[] {
		const [first, ...others] = list;
		const same = first && others.every((a) => a.groups.join() === first.groups.join());
		return same ? [...first.groups] : [];
	}

	let groups = $state<string[]>([]);
	let suggestions = $state<string[]>([]);
	let error = $state('');
	let input = $state<GroupsInput | null>(null);

	$effect(() => {
		if (open) {
			groups = sharedGroups(apps);
			error = '';
			api.groups().then(
				(g) => (suggestions = g),
				() => (suggestions = [])
			);
		}
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (input && !input.flush()) return;
		error = '';
		try {
			await onsubmit({ groups });
			open = false;
		} catch (err) {
			error = err instanceof Error ? err.message : m.common_something_went_wrong();
		}
	}
</script>

<Modal {title} bind:open {busy} size="sm">
	{#snippet body()}
		<form id="app-access-form" class="form" onsubmit={submit}>
			{#if apps.length > 1}
				<Text size="sm" tone="muted">
					{m.app_access_replaces({ hosts: apps.map((a) => a.host).join(', ') })}
				</Text>
			{/if}
			<Field
				label={m.app_access_groups_label()}
				for="app-groups"
				hint={`${groups.length ? m.app_access_groups_help() : m.app_access_nobody_help()} ${m.groups_hint()}`}
			>
				<GroupsInput bind:this={input} id="app-groups" bind:value={groups} {suggestions} />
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
		<Button variant="primary" type="submit" form="app-access-form" loading={busy}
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
