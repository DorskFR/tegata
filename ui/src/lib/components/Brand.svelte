<script lang="ts">
	import { asset, resolve } from '$app/paths';
	import { m } from '#paraglide/messages.js';

	let { to = '/(app)' }: { to?: '/(app)' | '/login' } = $props();
</script>

<a class="brand" href={resolve(to)} aria-label={m.brand_home_label()}>
	<img src={asset('favicon.svg')} alt="" />
	<span>tegata</span>
</a>
