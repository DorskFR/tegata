<script lang="ts">
	import { Button, Callout, CopyButton, Heading, Text } from '@dorsk/tsumikit';
	import type { Device, Enrollment } from '#lib/api';
	import { linkState } from '#lib/devices';
	import { formatCountdown } from '#lib/format';
	import { m } from '#paraglide/messages.js';
	import Qr from './Qr.svelte';
	import StatusBadge from './StatusBadge.svelte';

	let {
		device,
		enrollment,
		onclose
	}: { device: Device; enrollment: Enrollment; onclose: () => void } = $props();

	let now = $state(Date.now());
	$effect(() => {
		const id = setInterval(() => (now = Date.now()), 1000);
		return () => clearInterval(id);
	});

	const link = $derived(linkState(device, enrollment, now));
	const countdown = $derived(formatCountdown(enrollment.expires_at, now));
</script>

<section class="panel" aria-labelledby="enroll-title">
	<header class="head">
		<div>
			<Text variant="eyebrow" tone="muted">{m.enrollment_eyebrow()}</Text>
			<Heading level={2} size="lg" id="enroll-title">{device.name}</Heading>
		</div>
		<div class="head-side">
			<StatusBadge status={device.status} />
			<Button variant="ghost" size="sm" onclick={onclose}>{m.enrollment_close()}</Button>
		</div>
	</header>

	{#snippet password()}
		<div class="item">
			<Text variant="label" tone="muted">{m.enrollment_password()}</Text>
			<div class="value">
				<output class="password" aria-label={m.enrollment_password_label()}
					>{enrollment.password}</output
				>
				<CopyButton text={enrollment.password} label={m.enrollment_copy_password()} box="sm" />
			</div>
		</div>
	{/snippet}

	{#if link === 'installed'}
		<Callout tone="ok" title={m.enrollment_installed_title()}>
			{m.enrollment_installed_body()}
		</Callout>
		{@render password()}
	{:else if link === 'expired'}
		<Callout tone="warn" title={m.enrollment_expired_title()}>
			{m.enrollment_expired_body()}
		</Callout>
	{:else if link === 'revoked'}
		<Callout tone="warn" title={m.enrollment_revoked_title()}>
			{m.enrollment_revoked_body()}
		</Callout>
	{:else}
		<div class="body">
			<div class="qr-wrap">
				<Qr value={enrollment.url} label={m.enrollment_qr_label()} />
			</div>
			<div class="details">
				<div class="item">
					<Text variant="label" tone="muted">{m.enrollment_link()}</Text>
					<div class="value">
						<Text mono size="sm" wrap="anywhere" class="url">{enrollment.url}</Text>
						<CopyButton text={enrollment.url} label={m.enrollment_copy_link()} box="sm" />
					</div>
				</div>
				{@render password()}
				<div class="item">
					<Text variant="label" tone="muted">{m.enrollment_expires()}</Text>
					<Text numeric size="lg" weight="medium" aria-live="polite">
						{m.enrollment_expires_in({ countdown })}
					</Text>
				</div>
			</div>
		</div>
		<Callout tone="info" title={m.enrollment_howto_title()}>
			{m.enrollment_howto_body()}
		</Callout>
	{/if}
</section>

<style>
	.panel {
		display: flex;
		flex-direction: column;
		gap: var(--sp-4);
		padding: var(--sp-4);
		border: 1px solid var(--c-border);
		border-radius: var(--r-lg);
		background: var(--c-bg-elev);
		box-shadow: var(--shadow-sm);
	}
	.head {
		display: flex;
		justify-content: space-between;
		align-items: flex-start;
		gap: var(--sp-3);
		flex-wrap: wrap;
	}
	.head-side {
		display: flex;
		align-items: center;
		gap: var(--sp-2);
	}
	.body {
		display: grid;
		grid-template-columns: minmax(0, 16rem) 1fr;
		gap: var(--sp-4);
		align-items: start;
	}
	.qr-wrap {
		padding: var(--sp-2);
		/* tsumikit-lint-ignore no-raw-color -- quiet zone of the QR code */
		background: #fff;
		border-radius: var(--r-md);
	}
	.details {
		display: flex;
		flex-direction: column;
		gap: var(--sp-4);
		min-width: 0;
	}
	.item {
		display: flex;
		flex-direction: column;
		gap: var(--sp-1);
	}
	.value {
		display: flex;
		align-items: center;
		gap: var(--sp-2);
		min-width: 0;
	}
	.value :global(.url) {
		flex: 1 1 auto;
		min-width: 0;
	}
	.password {
		flex: 1 1 auto;
		min-width: 0;
		/* tsumikit-lint-ignore no-raw-font -- a generated password is copied by hand */
		font-family: var(--font-mono);
		font-size: var(--fs-xl);
		font-weight: 600;
		letter-spacing: 0.08em;
		overflow-wrap: anywhere;
		padding: var(--sp-2) var(--sp-3);
		border: 1px dashed var(--c-border-strong);
		border-radius: var(--r-md);
		background: var(--c-bg);
		user-select: all;
	}
	@media (max-width: 40rem) {
		.body {
			grid-template-columns: 1fr;
		}
		.qr-wrap {
			max-width: 18rem;
			margin-inline: auto;
		}
	}
</style>
