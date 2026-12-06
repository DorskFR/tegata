<script lang="ts">
	import type { MessagePart } from '#paraglide/runtime.js';

	let { parts }: { parts: MessagePart[] } = $props();

	const segments = $derived.by(() => {
		const out: { text: string; strong: boolean }[] = [];
		let depth = 0;
		for (const p of parts) {
			if (p.type === 'text') out.push({ text: p.value, strong: depth > 0 });
			else if (p.type === 'markup-start' && p.name === 'strong') depth++;
			else if (p.type === 'markup-end' && p.name === 'strong') depth--;
		}
		return out;
	});
</script>

{#each segments as s, i (i)}{#if s.strong}<strong>{s.text}</strong>{:else}{s.text}{/if}{/each}
