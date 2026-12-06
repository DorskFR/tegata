<script lang="ts">
	import { Button, Callout, Card, EmptyState, Heading, Text } from '@dorsk/tsumikit';
	import { enrollFileUrl } from '#lib/api';
	import Markup from '#lib/components/Markup.svelte';
	import { formatDate, relativeTime } from '#lib/format';
	import { detectPlatform } from '#lib/platform';
	import { m } from '#paraglide/messages.js';

	let { data } = $props();

	const platform = detectPlatform(navigator.userAgent);
	const profileUrl = $derived(enrollFileUrl(data.token, 'mobileconfig'));
	const p12Url = $derived(enrollFileUrl(data.token, 'p12'));
	const applePrimary = platform === 'apple';

	let now = $state(Date.now());
	$effect(() => {
		const id = setInterval(() => (now = Date.now()), 15_000);
		return () => clearInterval(id);
	});
	const expired = $derived(data.info ? Date.parse(data.info.expires_at) <= now : false);
	let used = $state(false);
</script>

<svelte:head>
	<title>{m.enroll_page_title()}</title>
</svelte:head>

<div class="wrap">
	{#if data.error}
		<EmptyState
			tone="danger"
			title={m.enroll_unreachable_title()}
			description={data.error}
			actionLabel={m.enroll_try_again()}
			onAction={() => location.reload()}
		/>
	{:else if !data.info || expired}
		<EmptyState
			tone="warn"
			title={m.enroll_gone_title()}
			description={m.enroll_gone_description()}
		/>
	{:else}
		<Card padding="lg">
			<div class="col">
				<div>
					<Text variant="eyebrow" tone="muted">{m.enroll_certificate_for()}</Text>
					<Heading level={1} size="xl" wrap="balance">{data.info.device_name}</Heading>
					<Text as="p" tone="muted" size="sm" title={formatDate(data.info.expires_at)}>
						{m.enroll_link_expires({ time: relativeTime(data.info.expires_at, now) })}
					</Text>
				</div>

				{#if used}
					<Callout tone="ok" title={m.enroll_used_title()}>
						{m.enroll_used_body()}
					</Callout>
				{:else}
					<Callout tone="warn">
						{m.enroll_warning()}
					</Callout>
				{/if}

				<div class="actions">
					<Button
						as="a"
						href={applePrimary ? profileUrl : p12Url}
						variant="primary"
						size="lg"
						block
						onclick={() => (used = true)}
					>
						{applePrimary ? m.enroll_install_profile() : m.enroll_download_p12()}
					</Button>
					<Button
						as="a"
						href={applePrimary ? p12Url : profileUrl}
						variant="ghost"
						size="md"
						block
						onclick={() => (used = true)}
					>
						{applePrimary ? m.enroll_download_p12_instead() : m.enroll_install_apple_instead()}
					</Button>
				</div>

				<div class="hints">
					<Heading level={2} size="md">{m.enroll_howto_title()}</Heading>
					<Text as="p" size="sm" tone="muted">
						{m.enroll_howto_intro()}
					</Text>
					{#if platform === 'apple'}
						<ol>
							<li><Markup parts={m.enroll_apple_step_download.parts()} /></li>
							<li><Markup parts={m.enroll_apple_step_install.parts()} /></li>
							<li>{m.enroll_step_password()}</li>
						</ol>
					{:else if platform === 'android'}
						<ol>
							<li>{m.enroll_step_download_p12()}</li>
							<li><Markup parts={m.enroll_android_step_install.parts()} /></li>
							<li>{m.enroll_android_step_password()}</li>
						</ol>
					{:else}
						<ol>
							<li>{m.enroll_step_download_p12()}</li>
							<li><Markup parts={m.enroll_desktop_step_install.parts()} /></li>
							<li>{m.enroll_step_password()}</li>
						</ol>
					{/if}
				</div>
			</div>
		</Card>
	{/if}
</div>

<style>
	.wrap {
		display: flex;
		flex-direction: column;
		gap: var(--sp-5);
		max-width: 30rem;
		margin: var(--sp-6) auto 0;
		padding-bottom: var(--sp-8);
	}
	.col {
		display: flex;
		flex-direction: column;
		gap: var(--sp-5);
	}
	.actions {
		display: flex;
		flex-direction: column;
		gap: var(--sp-2);
	}
	.hints {
		display: flex;
		flex-direction: column;
		gap: var(--sp-2);
	}
	.hints ol {
		margin: 0;
		padding-inline-start: 1.25rem;
		display: flex;
		flex-direction: column;
		gap: var(--sp-2);
		font-size: var(--fs-sm);
		line-height: 1.5;
	}
</style>
