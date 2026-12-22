<script lang="ts">
	import '../app.css';
	import { Hmm } from '@dorsk/hmm';
	import { Button, Container, Icon, ThemePicker, Toaster, theme, toasts } from '@dorsk/tsumikit';
	import { goto, invalidateAll } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { api } from '#lib/api';
	import Brand from '#lib/components/Brand.svelte';
	import { m } from '#paraglide/messages.js';

	let { children } = $props();

	if (!localStorage.getItem('tsumikit-theme')) {
		theme.hydrate({ mode: 'auto', light: 'light', dark: 'dark' });
	}

	const authed = $derived(page.data.session?.authenticated === true);
	const path = $derived(page.url.pathname);

	const uiVersion = __UI_VERSION__;
	let serverVersion = $state('');
	let feedbackUrl = $state('');
	$effect(() => {
		api
			.version()
			.then((v) => (serverVersion = v.version))
			.catch(() => {});
		api
			.session()
			.then((s) => (feedbackUrl = s.feedback_url ?? ''))
			.catch(() => {});
	});

	let loggingOut = $state(false);
	async function logout() {
		loggingOut = true;
		try {
			await api.auth.logout();
			await invalidateAll();
			await goto(resolve('/login'));
		} catch (e) {
			toasts.error(e instanceof Error ? e.message : m.nav_log_out_failed());
		} finally {
			loggingOut = false;
		}
	}
</script>

<svelte:head>
	<title>tegata</title>
</svelte:head>

<header class="top">
	<div class="bar">
		<div class="identity">
			<Brand to={authed ? '/(app)' : '/login'} />
			<small class="versions" aria-label={m.header_versions_label()}>
				{#if serverVersion}<span>{m.header_server_version({ version: serverVersion })}</span>{/if}
				<span>{m.header_ui_version({ version: uiVersion })}</span>
			</small>
		</div>
		{#if authed}
			<nav class="nav" aria-label={m.nav_main_label()}>
				<a href={resolve('/(app)')} aria-current={path === '/' ? 'page' : undefined}>
					{m.nav_devices()}
				</a>
				<a
					href={resolve('/(app)/apps')}
					aria-current={path.startsWith('/apps') ? 'page' : undefined}
				>
					{m.nav_apps()}
				</a>
				<a
					href={resolve('/(app)/passkeys')}
					aria-current={path.startsWith('/passkeys') ? 'page' : undefined}
				>
					{m.nav_passkeys()}
				</a>
			</nav>
		{/if}
		<div class="tools">
			<ThemePicker auto variant="ghost" box="sm" />
			{#if authed}
				<Button
					variant="ghost"
					size="sm"
					collapseLabel="mobile"
					onclick={logout}
					loading={loggingOut}
				>
					<Icon name="log-out" />
					<span data-label>{m.nav_log_out()}</span>
				</Button>
			{/if}
		</div>
	</div>
</header>
<Container as="main">
	{@render children()}
</Container>
<Toaster />
{#if !path.startsWith('/enroll/')}
	<Hmm
		projectKey="tegata"
		endpoint={feedbackUrl}
		launcher={{ form: 'edge', side: 'right', align: 'end' }}
		context={() => ({
			app: 'tegata',
			uiVersion,
			serverVersion,
			route: page.route.id ?? path
		})}
	/>
{/if}

<style>
	.top {
		position: sticky;
		top: 0;
		z-index: 10;
		background: var(--c-bg-elev);
		border-bottom: 1px solid var(--c-border);
		padding-top: env(safe-area-inset-top);
	}
	.bar {
		display: flex;
		align-items: center;
		gap: var(--sp-4);
		max-width: var(--content-max);
		margin-inline: auto;
		padding: var(--sp-2) var(--sp-4);
		min-height: 3.25rem;
	}
	.identity {
		display: flex;
		flex-direction: column;
		flex: none;
		line-height: 1.1;
	}
	.versions {
		display: flex;
		gap: var(--sp-2);
		padding-inline-start: calc(var(--brand-size) + var(--sp-2));
		color: var(--text-muted);
		font-size: 0.6875rem;
		font-variant-numeric: tabular-nums;
	}
	.nav {
		display: flex;
		gap: var(--sp-1);
	}
	.nav a {
		display: inline-flex;
		align-items: center;
		min-height: 2.5rem;
		padding: 0 var(--sp-3);
		border-radius: var(--r-md);
		color: var(--text-muted);
		font-weight: 500;
		text-decoration: none;
	}
	.nav a:hover {
		color: var(--text);
		background: var(--c-bg-elev-2);
	}
	.nav a[aria-current='page'] {
		color: var(--text);
		background: var(--c-bg-elev-2);
	}
	.tools {
		display: flex;
		align-items: center;
		gap: var(--sp-2);
		margin-inline-start: auto;
		flex: none;
	}
	@media (max-width: 39.999rem) {
		.bar {
			gap: var(--sp-2);
			padding-inline: var(--sp-3);
		}
		.bar :global(.brand span) {
			display: none;
		}
		.versions {
			flex-direction: column;
			gap: 0;
			padding-inline-start: 0;
			font-size: 0.625rem;
		}
		.nav {
			min-width: 0;
			overflow-x: auto;
			scrollbar-width: none;
		}
		.nav a {
			padding-inline: var(--sp-2);
			white-space: nowrap;
		}
	}
</style>
