<script lang="ts">
	import { m } from '#paraglide/messages.js';
	import { asset, resolve } from '$app/paths';

	let { to = '/(app)' }: { to?: '/(app)' | '/login' } = $props();
</script>

<a class="brand" href={resolve(to)} aria-label={m.brand_home_label()}>
	<img src={asset('favicon.svg')} alt="" />
	<span>tegata</span>
</a>
