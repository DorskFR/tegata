<script lang="ts">
	import {
		Badge,
		Button,
		ConfirmModal,
		CopyButton,
		EmptyState,
		Heading,
		Text,
		Timestamp,
		toasts
	} from '@dorsk/tsumikit';
	import { ApiError, api, type Config, type Created, type Device } from '#lib/api';
	import DeviceDialog from '#lib/components/DeviceDialog.svelte';
	import EnrollmentPanel from '#lib/components/EnrollmentPanel.svelte';
	import GroupBadge from '#lib/components/GroupBadge.svelte';
	import GroupsDialog from '#lib/components/GroupsDialog.svelte';
	import LockoutConfirm from '#lib/components/LockoutConfirm.svelte';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import { revocationPending, revokedToast } from '#lib/devices';
	import { formatDate, relativeTime, shortFingerprint } from '#lib/format';
	import { ReplicatedList } from '#lib/replicated';
	import { m } from '#paraglide/messages.js';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';

	let devices = $state<Device[] | null>(null);
	let config = $state<Config | null>(null);
	let loadError = $state('');
	let dialogOpen = $state(false);
	let dialogDevice = $state<Device | null>(null);
	let dialogBusy = $state(false);
	let groupsOpen = $state(false);
	let groupsDevice = $state<Device | null>(null);
	let groupsBusy = $state(false);
	let panel = $state<Created | null>(null);
	let confirm = $state<{ kind: 'revoke' | 'delete'; device: Device } | null>(null);
	let confirmBusy = $state(false);
	let pendingAction = $state<string | null>(null);

	const list = new ReplicatedList<Device>({
		load: api.devices.list,
		key: (d) => d.id,
		order: (d) => d.name.toLowerCase(),
		show: (items) => (devices = items),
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
			loadError = e instanceof Error ? e.message : m.devices_load_failed();
		}
	}

	$effect(() => {
		refresh();
		api.config().then(
			(c) => (config = c),
			(e: unknown) => toasts.error(e instanceof Error ? e.message : m.devices_config_failed())
		);
		return () => list.stop();
	});

	$effect(() => {
		if (!panel) return;
		const id = setInterval(refresh, 5000);
		return () => clearInterval(id);
	});

	const panelDevice = $derived.by(() => {
		if (!panel) return null;
		const id = panel.device.id;
		return devices?.find((d) => d.id === id) ?? panel.device;
	});

	function openCreate() {
		dialogDevice = null;
		dialogOpen = true;
	}
	function openRotate(device: Device) {
		dialogDevice = device;
		dialogOpen = true;
	}

	function openGroups(device: Device) {
		groupsDevice = device;
		groupsOpen = true;
	}

	let lockout = $state<{ message: string; apply: () => Promise<void> } | null>(null);

	async function submitGroups(groups: string[]) {
		const device = groupsDevice;
		if (!device) return;
		const save = async (confirmed: boolean) => {
			list.put(await api.devices.setGroups(device.id, groups, confirmed));
			toasts.ok(m.devices_groups_updated({ name: device.name }));
		};
		groupsBusy = true;
		try {
			await save(false);
		} catch (e) {
			if (!(e instanceof ApiError && e.lockout)) throw e;
			lockout = { message: e.message, apply: () => save(true) };
		} finally {
			groupsBusy = false;
		}
	}

	async function submitDialog(values: {
		name: string;
		owner: string;
		groups: string[];
		validity_days: number;
	}) {
		dialogBusy = true;
		try {
			const created = dialogDevice
				? await api.devices.rotate(dialogDevice.id, values.validity_days)
				: await api.devices.create(values);
			list.put(created.device);
			panel = created;
			toasts.ok(
				dialogDevice
					? m.devices_rotation_started()
					: m.devices_created({ name: created.device.name })
			);
		} finally {
			dialogBusy = false;
		}
	}

	async function newLink(device: Device) {
		pendingAction = device.id;
		try {
			const created = await api.devices.newEnrollment(device.id);
			list.put(created.device);
			panel = created;
		} catch (e) {
			toasts.error(e instanceof Error ? e.message : m.devices_new_link_failed());
		} finally {
			pendingAction = null;
		}
	}

	async function runConfirm() {
		if (!confirm) return;
		const { kind, device } = confirm;
		confirmBusy = true;
		try {
			if (kind === 'revoke') {
				const revoked = await api.devices.revoke(device.id);
				list.put(revoked);
				const { message, tone } = revokedToast(revoked);
				toasts.show(message, { tone, duration: tone === 'warn' ? 10000 : undefined });
			} else {
				await api.devices.remove(device.id);
				list.drop(device.id);
				toasts.ok(m.devices_deleted({ name: device.name }));
				if (panel?.device.id === device.id) panel = null;
			}
			confirm = null;
		} catch (e) {
			toasts.error(e instanceof Error ? e.message : m.devices_action_failed());
		} finally {
			confirmBusy = false;
		}
	}

	function canDelete(d: Device): boolean {
		return (
			d.status !== 'active' &&
			d.status !== 'expiring' &&
			d.status !== 'pending' &&
			!d.rotation &&
			!revocationPending(d)
		);
	}
	function canRevoke(d: Device): boolean {
		return (
			d.status === 'active' || d.status === 'expiring' || d.status === 'pending' || !!d.rotation
		);
	}
	function hasPendingCert(d: Device): boolean {
		return d.status === 'pending' || d.rotation?.state === 'pending';
	}
	function currentCert(d: Device) {
		return d.cert ?? d.rotation ?? d.history[0] ?? null;
	}
</script>

<svelte:head>
	<title>{m.devices_page_title()}</title>
</svelte:head>

<div class="page">
	<header class="head">
		<div>
			<Heading level={1} size="xl">{m.devices_title()}</Heading>
			<Text as="p" tone="muted">
				{m.devices_intro()}
			</Text>
		</div>
		<Button variant="primary" onclick={openCreate} disabled={!config}>{m.devices_new()}</Button>
	</header>

	{#if panel && panelDevice}
		<EnrollmentPanel
			device={panelDevice}
			enrollment={panel.enrollment}
			onclose={() => (panel = null)}
		/>
	{/if}

	{#if loadError}
		<EmptyState
			tone="danger"
			title={m.devices_load_failed_title()}
			description={loadError}
			actionLabel={m.common_retry()}
			onAction={refresh}
		/>
	{:else if devices === null}
		<EmptyState loading title={m.devices_loading()} />
	{:else if devices.length === 0}
		<EmptyState
			title={m.devices_empty_title()}
			description={m.devices_empty_description()}
			actionLabel={m.devices_new()}
			onAction={openCreate}
		/>
	{:else}
		<ul class="devices">
			{#each devices as d (d.id)}
				{@const cert = currentCert(d)}
				<li class="device" data-status={d.status}>
					<div class="cell title">
						<Text weight="medium" truncate>{d.name}</Text>
						<Text size="sm" tone="muted" truncate>{d.owner}</Text>
						{#if d.groups.length}
							<ul class="groups" aria-label={m.devices_groups_label()}>
								{#each d.groups as g (g)}
									<li><GroupBadge group={g} size="xs" /></li>
								{/each}
							</ul>
						{/if}
					</div>
					<div class="cell status">
						<StatusBadge status={d.status} />
						{#if d.rotation}
							<Text size="xs" tone="muted">{m.devices_rotation_waiting()}</Text>
						{/if}
						{#if revocationPending(d)}
							<Badge tone="warn" size="sm" title={m.devices_ca_pending_title()}>
								{m.devices_ca_pending()}
							</Badge>
						{/if}
					</div>
					<div class="cell expiry">
						<span class="label">{m.devices_expires()}</span>
						{#if cert}
							<Text size="sm" title={formatDate(cert.not_after)}>
								{d.status === 'expired'
									? m.devices_expired_time({ time: relativeTime(cert.not_after) })
									: relativeTime(cert.not_after)}
							</Text>
						{:else}
							<Text size="sm" tone="faint">—</Text>
						{/if}
					</div>
					<div class="cell seen">
						<span class="label">{m.devices_last_seen()}</span>
						{#if d.last_seen}
							<Text size="sm">
								<Timestamp value={d.last_seen.at} mode="relative" details={false} tone="inherit" />
								{#if d.last_seen.ip}
									<Text tone="muted" mono size="xs">· {d.last_seen.ip}</Text>
								{/if}
							</Text>
						{:else}
							<Text size="sm" tone="faint">{m.devices_never()}</Text>
						{/if}
						{#if d.stale}
							<Badge
								tone="warn"
								size="sm"
								title={m.devices_stale_title({
									days: config?.stale_days ?? m.devices_stale_many()
								})}
							>
								{m.devices_stale({ days: config?.stale_days ?? m.devices_stale_many() })}
							</Badge>
						{/if}
					</div>
					<div class="cell fp">
						<span class="label">{m.devices_fingerprint()}</span>
						{#if cert}
							<span class="fp-value">
								<Text mono size="xs" title={cert.fingerprint_sha256}>
									{shortFingerprint(cert.fingerprint_sha256)}
								</Text>
								<CopyButton
									text={cert.fingerprint_sha256}
									label={m.devices_copy_fingerprint()}
									box="xs"
									variant="ghost"
								/>
							</span>
						{:else}
							<Text size="xs" tone="faint">—</Text>
						{/if}
					</div>
					<div class="cell actions">
						{#if hasPendingCert(d)}
							<Button size="sm" onclick={() => newLink(d)} loading={pendingAction === d.id}>
								{m.devices_new_link()}
							</Button>
						{/if}
						<Button size="sm" variant="ghost" onclick={() => openGroups(d)}
							>{m.devices_edit_groups()}</Button
						>
						{#if d.status !== 'revoked'}
							<Button size="sm" variant="ghost" onclick={() => openRotate(d)} disabled={!config}>
								{m.devices_rotate()}
							</Button>
						{/if}
						{#if canRevoke(d)}
							<Button
								size="sm"
								variant="ghost"
								hoverDanger
								onclick={() => (confirm = { kind: 'revoke', device: d })}
							>
								{m.devices_revoke()}
							</Button>
						{/if}
						{#if canDelete(d)}
							<Button
								size="sm"
								variant="ghost"
								hoverDanger
								onclick={() => (confirm = { kind: 'delete', device: d })}
							>
								{m.devices_delete()}
							</Button>
						{/if}
					</div>
				</li>
			{/each}
		</ul>
	{/if}
</div>

<DeviceDialog
	bind:open={dialogOpen}
	{config}
	device={dialogDevice}
	busy={dialogBusy}
	onsubmit={submitDialog}
/>

<GroupsDialog
	bind:open={groupsOpen}
	device={groupsDevice}
	busy={groupsBusy}
	onsubmit={submitGroups}
/>

<LockoutConfirm bind:pending={lockout} />

<ConfirmModal
	open={confirm !== null}
	title={confirm?.kind === 'delete' ? m.devices_delete_title() : m.devices_revoke_title()}
	message={confirm?.kind === 'delete'
		? m.devices_delete_message({ name: confirm?.device.name ?? '' })
		: m.devices_revoke_message({ name: confirm?.device.name ?? '' })}
	tone="danger"
	confirmLabel={confirm?.kind === 'delete' ? m.devices_delete() : m.devices_revoke()}
	busy={confirmBusy}
	onconfirm={runConfirm}
	oncancel={() => (confirm = null)}
/>

<style>
	.head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: var(--sp-3);
		flex-wrap: wrap;
	}
	.devices {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--sp-3);
	}
	.device {
		display: grid;
		grid-template-columns: minmax(0, 1.4fr) auto minmax(0, 1fr) minmax(0, 1.2fr) auto auto;
		grid-template-areas: 'title status expiry seen fp actions';
		align-items: center;
		gap: var(--sp-3) var(--sp-4);
		padding: var(--sp-3) var(--sp-4);
		border: 1px solid var(--c-border);
		border-radius: var(--r-lg);
		background: var(--c-surface);
	}
	.device[data-status='revoked'],
	.device[data-status='expired'] {
		opacity: 0.75;
	}
	.cell {
		display: flex;
		flex-direction: column;
		gap: var(--sp-0-5);
		min-width: 0;
	}
	.title {
		grid-area: title;
	}
	.groups {
		list-style: none;
		margin: var(--sp-0-5) 0 0;
		padding: 0;
		display: flex;
		flex-wrap: wrap;
		gap: var(--sp-1);
	}
	.status {
		grid-area: status;
		align-items: flex-start;
	}
	.expiry {
		grid-area: expiry;
	}
	.seen {
		grid-area: seen;
	}
	.fp {
		grid-area: fp;
	}
	.fp-value {
		display: inline-flex;
		align-items: center;
		gap: var(--sp-1);
	}
	.actions {
		grid-area: actions;
		flex-direction: row;
		flex-wrap: wrap;
		justify-content: flex-end;
		gap: var(--sp-1);
	}
	.label {
		display: none;
		font-size: var(--fs-xs);
		color: var(--text-muted);
	}
	@media (max-width: 64rem) {
		.device {
			grid-template-columns: minmax(0, 1fr) auto;
			grid-template-areas:
				'title status'
				'expiry seen'
				'fp fp'
				'actions actions';
			align-items: start;
		}
		.label {
			display: block;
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
