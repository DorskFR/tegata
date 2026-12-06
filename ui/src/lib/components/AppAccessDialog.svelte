<script lang="ts">
	import { Button, Field, Modal, Switch, Text } from '@dorsk/tsumikit';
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

	function sharedAccess(list: App[]): AppAccess {
		const [first, ...others] = list;
		const same =
			first &&
			others.every(
				(a) => a.restricted === first.restricted && a.groups.join() === first.groups.join()
			);
		return same
			? { restricted: first.restricted, groups: [...first.groups] }
			: { restricted: false, groups: [] };
	}

	let restricted = $state(false);
	let groups = $state<string[]>([]);
	let suggestions = $state<string[]>([]);
	let error = $state('');
	let input = $state<GroupsInput | null>(null);

	$effect(() => {
		if (open) {
			({ restricted, groups } = sharedAccess(apps));
			error = '';
			api.groups().then(
				(g) => (suggestions = g),
				() => (suggestions = [])
			);
		}
	});

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (restricted && input && !input.flush()) return;
		if (restricted && groups.length === 0) {
			error = m.app_access_groups_required();
			return;
		}
		error = '';
		try {
			await onsubmit({ restricted, groups: restricted ? groups : [] });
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
			<div class="toggle">
				<Switch
					id="app-restricted"
					bind:checked={restricted}
					label={m.app_access_restrict_label()}
				/>
				<div class="toggle-text">
					<label for="app-restricted">{m.app_access_restrict_label()}</label>
					<Text size="sm" tone="muted">
						{restricted ? m.app_access_restricted_help() : m.app_access_open_help()}
					</Text>
				</div>
			</div>
			{#if restricted}
				<Field label={m.app_access_groups_label()} for="app-groups" hint={m.groups_hint()}>
					<GroupsInput
						bind:this={input}
						id="app-groups"
						bind:value={groups}
						{suggestions}
						invalid={error !== '' && groups.length === 0}
					/>
				</Field>
			{/if}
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
	.toggle {
		display: flex;
		align-items: flex-start;
		gap: var(--sp-3);
	}
	.toggle-text {
		display: flex;
		flex-direction: column;
		gap: 2px;
	}
	.toggle-text label {
		font-weight: 500;
	}
	.error {
		margin: 0;
		color: var(--danger);
		font-size: var(--fs-sm);
	}
</style>
