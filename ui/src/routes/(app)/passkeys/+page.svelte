<script lang="ts">
	import {
		Button,
		Card,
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
	import { ApiError, api, type Passkey } from '#lib/api';
	import { registerPasskey } from '#lib/passkeys';
	import { ReplicatedList } from '#lib/replicated';
	import { m } from '#paraglide/messages.js';

	let passkeys = $state<Passkey[] | null>(null);
	let loadError = $state('');
	let addOpen = $state(false);
	let addName = $state('');
	let addError = $state('');
	let addBusy = $state(false);
	let removing = $state<Passkey | null>(null);
	let removeBusy = $state(false);

	const list = new ReplicatedList<Passkey>({
		load: api.passkeys.list,
		key: (p) => p.id,
		show: (items) => (passkeys = items),
		reload: refresh
	});

	async function refresh() {
		try {
			await list.refresh();
			loadError = '';
		} catch (e) {
			loadError = e instanceof Error ? e.message : m.passkeys_load_failed();
		}
	}
	$effect(() => {
		refresh();
		return () => list.stop();
	});

	function openAdd() {
		addName = '';
		addError = '';
		addOpen = true;
	}

	async function add(e: SubmitEvent) {
		e.preventDefault();
		if (!addName.trim()) {
			addError = m.passkeys_name_required();
			return;
		}
		addBusy = true;
		addError = '';
		try {
			await registerPasskey(addName.trim());
			await list.added().catch(refresh);
			addOpen = false;
			toasts.ok(m.passkeys_added_toast());
		} catch (err) {
			addError = err instanceof Error ? err.message : m.passkeys_add_failed();
		} finally {
			addBusy = false;
		}
	}

	async function remove() {
		if (!removing) return;
		removeBusy = true;
		try {
			await api.passkeys.remove(removing.id);
			list.drop(removing.id);
			toasts.ok(m.passkeys_removed({ name: removing.name }));
			removing = null;
		} catch (e) {
			toasts.error(e instanceof ApiError ? e.message : m.passkeys_remove_failed());
		} finally {
			removeBusy = false;
		}
	}
</script>

<svelte:head>
	<title>{m.passkeys_page_title()}</title>
</svelte:head>

<div class="page">
	<header class="head">
		<div>
			<Heading level={1} size="xl">{m.passkeys_title()}</Heading>
			<Text as="p" tone="muted">{m.passkeys_intro()}</Text>
		</div>
		<Button variant="primary" onclick={openAdd}>{m.passkeys_add()}</Button>
	</header>

	{#if loadError}
		<EmptyState
			tone="danger"
			title={m.passkeys_load_failed_title()}
			description={loadError}
			actionLabel={m.common_retry()}
			onAction={refresh}
		/>
	{:else if passkeys === null}
		<EmptyState loading title={m.passkeys_loading()} />
	{:else}
		<ul class="list">
			{#each passkeys as pk (pk.id)}
				<li>
					<Card>
						<div class="entry">
							<div class="info">
								<Text weight="medium">{pk.name}</Text>
								<Text size="sm" tone="muted">
									{m.passkeys_added()}
									<Timestamp value={pk.created_at} mode="date" details={false} tone="inherit" />
									·
									{#if pk.last_used_at}
										{m.passkeys_last_used()}
										<Timestamp
											value={pk.last_used_at}
											mode="relative"
											details={false}
											tone="inherit"
										/>
									{:else}
										{m.passkeys_never_used()}
									{/if}
								</Text>
							</div>
							<Button
								variant="ghost"
								size="sm"
								hoverDanger
								disabled={passkeys.length < 2}
								title={passkeys.length < 2 ? m.passkeys_last_cannot_remove() : undefined}
								onclick={() => (removing = pk)}
							>
								{m.common_remove()}
							</Button>
						</div>
					</Card>
				</li>
			{/each}
		</ul>
		{#if passkeys.length < 2}
			<Text as="p" size="sm" tone="muted">
				{m.passkeys_add_second()}
			</Text>
		{/if}
	{/if}
</div>

<Modal title={m.passkeys_add()} bind:open={addOpen} busy={addBusy} size="sm">
	{#snippet body()}
		<form id="add-passkey" class="form" onsubmit={add}>
			<Field
				label={m.passkeys_name_label()}
				for="new-passkey-name"
				hint={m.common_passkey_name_hint()}
			>
				<Input
					id="new-passkey-name"
					bind:value={addName}
					placeholder={m.common_passkey_name_placeholder()}
					autocomplete="off"
					required
				/>
			</Field>
			{#if addError}
				<Text as="p" tone="danger" size="sm" role="alert">{addError}</Text>
			{/if}
		</form>
	{/snippet}
	{#snippet footer()}
		<Button variant="ghost" onclick={() => (addOpen = false)} disabled={addBusy}
			>{m.common_cancel()}</Button
		>
		<Button variant="primary" type="submit" form="add-passkey" loading={addBusy}
			>{m.passkeys_register()}</Button
		>
	{/snippet}
</Modal>

<ConfirmModal
	open={removing !== null}
	title={m.passkeys_remove_title()}
	message={m.passkeys_remove_message({ name: removing?.name ?? '' })}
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
	.list {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--sp-3);
	}
	.entry {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--sp-3);
	}
	.info {
		display: flex;
		flex-direction: column;
		gap: var(--sp-1);
		min-width: 0;
	}
	.form {
		display: flex;
		flex-direction: column;
		gap: var(--sp-4);
	}
</style>
