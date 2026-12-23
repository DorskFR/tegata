<script lang="ts">
	import { EmptyState } from '@dorsk/tsumikit';
	import { m } from '#paraglide/messages.js';
	import { page } from '$app/state';

	const title = $derived(page.status === 404 ? m.error_not_found_title() : m.error_title());
	const description = $derived(
		page.status === 404
			? m.error_not_found_description()
			: (page.error?.message ?? m.error_description())
	);
</script>

<div class="page">
	<EmptyState
		{title}
		{description}
		tone={page.status === 404 ? 'neutral' : 'danger'}
		actionLabel={m.error_action()}
		onAction={() => (location.href = '/')}
	/>
</div>
