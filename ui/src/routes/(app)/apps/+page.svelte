<script lang="ts">
	import {
		Badge,
		Button,
		Callout,
		Checkbox,
		ConfirmModal,
		EmptyState,
		Field,
		Heading,
		Input,
		Modal,
		Text,
		Timestamp,
		toasts
	} from '@dorsk/tsumikit';
	import { ApiError, type App, type AppAccess, api, type Config } from '#lib/api';
	import AppAccessDialog from '#lib/components/AppAccessDialog.svelte';
	import GroupBadge from '#lib/components/GroupBadge.svelte';
	import LockoutConfirm from '#lib/components/LockoutConfirm.svelte';
	import { normalizeHost } from '#lib/hosts';
	import { ReplicatedList } from '#lib/replicated';
	import { m } from '#paraglide/messages.js';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let apps = $state<App[] | null>(null);
	let loadError = $state('');
	let config = $state<Config | null>(null);
	let selected = $state<string[]>([]);
	let accessOpen = $state(false);
	let accessApps = $state<App[]>([]);
	let accessBusy = $state(false);
	let lockout = $state<{ message: string; apply: () => Promise<void> } | null>(null);

	const thisDevice = $derived(config?.this_device ?? null);
	const allSelected = $derived(apps !== null && apps.length > 0 && selected.length === apps.length);
	let addOpen = $state(false);
	let addHost = $state('');
	let addError = $state('');
	let addBusy = $state(false);
	let removing = $state<App | null>(null);
	let removeBusy = $state(false);

	const list = new ReplicatedList<App>({
		load: api.apps.list,
		key: (a) => a.host,
		order: (a) => a.host,
		show: (items) => {
			apps = items;
			const hosts = new Set(items.map((a) => a.host));
			selected = selected.filter((h) => hosts.has(h));
		},
		reload: refresh
	});

	async function refresh() {
		try {
			await list.refresh();
			loadError = '';
		} catch (e) {
			if (e instanceof ApiError && e.status === 401) {
				await goto(resolve('/login'));
				return;
			}
			loadError = e instanceof Error ? e.message : m.apps_load_failed();
		}
	}
	$effect(() => {
		refresh();
		api.config().then(
			(c) => (config = c),
			() => (config = null)
		);
		return () => list.stop();
	});

	function toggle(host: string, on: boolean) {
		selected = on ? [...selected, host] : selected.filter((h) => h !== host);
	}
	function toggleAll(on: boolean) {
		selected = on && apps ? apps.map((a) => a.host) : [];
	}

	function openAccess(list: App[]) {
		accessApps = list;
		accessOpen = true;
	}
	async function submitAccess(access: AppAccess) {
		const hosts = accessApps.map((a) => a.host);
		const what = hosts.length === 1 ? (hosts[0] ?? '') : m.apps_count({ count: hosts.length });
		const save = async (confirmed: boolean) => {
			list.put(...(await api.apps.updateMany(hosts, access, confirmed)));
			toasts.ok(
				access.groups.length ? m.apps_access_saved_toast({ what }) : m.apps_closed_toast({ what })
			);
			if (hosts.length > 1) selected = [];
		};
		accessBusy = true;
		try {
			await save(false);
		} catch (e) {
			if (!(e instanceof ApiError && e.lockout)) throw e;
			lockout = { message: e.message, apply: () => save(true) };
		} finally {
			accessBusy = false;
		}
	}

	function openAdd() {
		addHost = '';
		addError = '';
		addOpen = true;
	}
	async function add(e: SubmitEvent) {
		e.preventDefault();
		const host = normalizeHost(addHost);
		if (!host) {
			addError = m.apps_host_invalid();
			return;
		}
		addBusy = true;
		addError = '';
		try {
			list.put(await api.apps.create(host));
			addOpen = false;
			toasts.ok(m.apps_added({ host }));
		} catch (err) {
			addError = err instanceof Error ? err.message : m.apps_add_failed();
		} finally {
			addBusy = false;
		}
	}

	async function remove() {
		if (!removing) return;
		removeBusy = true;
		try {
			await api.apps.remove(removing.host);
			list.drop(removing.host);
			toasts.ok(m.apps_removed({ host: removing.host }));
			removing = null;
		} catch (e) {
			toasts.error(e instanceof Error ? e.message : m.apps_remove_failed());
		} finally {
			removeBusy = false;
		}
	}
</script>

<svelte:head>
	<title>{m.apps_page_title()}</title>
</svelte:head>

<div class="page">
	<header class="head">
		<div>
			<Heading level={1} size="xl">{m.apps_title()}</Heading>
			<Text as="p" tone="muted">
				{m.apps_intro()}
			</Text>
		</div>
		<Button variant="primary" onclick={openAdd}>{m.apps_add()}</Button>
	</header>

	<Callout tone="info" icon="lock" title={m.apps_howto_title()}>
		{m.apps_howto_body()}
	</Callout>

	{#if thisDevice && thisDevice.name === null}
		<Callout tone="warn" icon="alert" title={m.apps_foreign_cert_title()}>
			{m.apps_foreign_cert_body({ host: config?.own_host ?? 'tegata' })}
		</Callout>
	{:else if thisDevice}
		<p class="this-device">
			<Text size="sm" tone="muted">{m.apps_you_are_on()}</Text>
			<Text size="sm" weight="medium">{thisDevice.name}</Text>
			{#each thisDevice.groups as g (g)}
				<GroupBadge group={g} size="xs" />
			{:else}
				<Text size="sm" tone="faint">{m.apps_no_groups()}</Text>
			{/each}
		</p>
	{/if}

	{#if loadError}
		<EmptyState
			tone="danger"
			title={m.apps_load_failed_title()}
			description={loadError}
			actionLabel={m.common_retry()}
			onAction={refresh}
		/>
	{:else if apps === null}
		<EmptyState loading title={m.apps_loading()} />
	{:else if apps.length === 0}
		<EmptyState
			title={m.apps_empty_title()}
			description={m.apps_empty_description()}
			actionLabel={m.apps_add()}
			onAction={openAdd}
		/>
	{:else}
		<div class="bulk" class:active={selected.length > 0}>
			<Checkbox
				checked={allSelected}
				indeterminate={selected.length > 0 && !allSelected}
				label={selected.length ? m.apps_selected({ count: selected.length }) : m.apps_select_all()}
				onchange={(e) => toggleAll(e.currentTarget.checked)}
			/>
			{#if selected.length}
				<div class="bulk-actions">
					<Button
						size="sm"
						onclick={() => openAccess(apps?.filter((a) => selected.includes(a.host)) ?? [])}
					>
						{m.apps_edit_access()}
					</Button>
					<Button size="sm" variant="ghost" onclick={() => (selected = [])}>{m.apps_clear()}</Button
					>
				</div>
			{/if}
		</div>
		<ul class="apps">
			{#each apps as app (app.host)}
				<li class="app" class:selected={selected.includes(app.host)}>
					<div class="cell select">
						<Checkbox
							checked={selected.includes(app.host)}
							label={m.apps_select_one({ host: app.host })}
							labelHidden
							onchange={(e) => toggle(app.host, e.currentTarget.checked)}
						/>
					</div>
					<div class="cell host">
						<Text weight="medium" mono truncate>{app.host}</Text>
						<Text size="sm" tone="muted">
							{#if app.last_seen}
								{m.apps_last_seen()}
								<Timestamp value={app.last_seen} mode="relative" details={false} tone="inherit" />
							{:else}
								{m.apps_no_traffic()}
							{/if}
						</Text>
					</div>
					<div class="cell access">
						{#if app.groups.length}
							<span class="access-row">
								<Badge tone="ok" size="sm" icon="unlock">{m.apps_open_to()}</Badge>
								<ul class="groups" aria-label={m.apps_allowed_groups()}>
									{#each app.groups as g (g)}
										<li><GroupBadge group={g} /></li>
									{/each}
								</ul>
							</span>
						{:else}
							<Badge tone="warn" size="sm" icon="lock">{m.apps_closed()}</Badge>
						{/if}
						{#if app.identities.length}
							<span class="access-row">
								<Badge tone="info" size="sm" icon="key-round">{m.apps_identities()}</Badge>
								<ul class="groups" aria-label={m.apps_identities_label()}>
									{#each app.identities as name (name)}
										<li><Badge size="sm" mono>{name}</Badge></li>
									{/each}
								</ul>
							</span>
						{/if}
					</div>
					<div class="cell actions">
						<Button size="sm" variant="ghost" onclick={() => openAccess([app])}
							>{m.apps_edit_access()}</Button
						>
						<Button size="sm" variant="ghost" hoverDanger onclick={() => (removing = app)}>
							{m.common_remove()}
						</Button>
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>

<AppAccessDialog
	bind:open={accessOpen}
	apps={accessApps}
	busy={accessBusy}
	onsubmit={submitAccess}
/>

<LockoutConfirm bind:pending={lockout} />

<Modal title={m.apps_add()} bind:open={addOpen} busy={addBusy} size="sm">
	{#snippet body()}
		<form id="add-app-form" class="form" onsubmit={add}>
			<Field
				label={m.apps_host_label()}
				for="app-host"
				hint={m.apps_host_hint()}
				error={addError || undefined}
			>
				<Input
					id="app-host"
					bind:value={addHost}
					placeholder="media.example.com"
					autocomplete="off"
					autocapitalize="off"
					spellcheck={false}
					mono
					invalid={addError !== ''}
					required
				/>
			</Field>
		</form>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => (addOpen = false)} disabled={addBusy}
			>{m.common_cancel()}</Button
		>
		<Button variant="primary" type="submit" form="add-app-form" loading={addBusy}
			>{m.apps_add_submit()}</Button
		>
	{/snippet}
</Modal>

<ConfirmModal
	open={removing !== null}
	title={m.apps_remove_title()}
	message={m.apps_remove_message({ host: removing?.host ?? '' })}
	tone="danger"
	confirmLabel={m.common_remove()}
	busy={removeBusy}
	onconfirm={remove}
	oncancel={() => (removing = null)}
/>

<style>
	.head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: var(--sp-3);
		flex-wrap: wrap;
	}
	.apps {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--sp-3);
	}
	.this-device {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--sp-1);
		margin: 0;
	}
	.bulk {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--sp-3);
		min-height: 2.25rem;
		padding: 0 var(--sp-4);
	}
	.bulk-actions {
		display: flex;
		gap: var(--sp-1);
	}
	.app.selected {
		border-color: var(--accent);
	}
	.select {
		grid-area: select;
	}
	.app {
		display: grid;
		grid-template-columns: auto minmax(0, 1.2fr) minmax(0, 2fr) auto;
		grid-template-areas: 'select host access actions';
		align-items: center;
		gap: var(--sp-3) var(--sp-4);
		padding: var(--sp-3) var(--sp-4);
		border: 1px solid var(--c-border);
		border-radius: var(--r-lg);
		background: var(--c-surface);
	}
	.cell {
		display: flex;
		flex-direction: column;
		gap: var(--sp-0-5);
		min-width: 0;
	}
	.host {
		grid-area: host;
	}
	.access {
		grid-area: access;
		align-items: flex-start;
	}
	.access-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--sp-1);
	}
	.groups {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--sp-1);
	}
	.actions {
		grid-area: actions;
		flex-direction: row;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--sp-1);
	}
	.form {
		display: flex;
		flex-direction: column;
		gap: var(--sp-4);
	}
	@media (max-width: 48rem) {
		.app {
			grid-template-columns: auto minmax(0, 1fr);
			grid-template-areas:
				'select host'
				'. access'
				'. actions';
			align-items: start;
		}
		.actions {
			justify-content: flex-start;
			padding-top: var(--sp-1);
			border-top: 1px solid var(--c-border);
		}
		.actions :global(button) {
			min-height: 2.75rem;
		}
	}
</style>
