import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ReplicatedList } from './replicated';

type App = { host: string; groups: string[] };

/** Two replicas behind one address: the second learns of the first one's changes later. */
function setup() {
	const first = new Map([
		['b.example', [] as string[]],
		['d.example', ['admin']]
	]);
	let second = new Map(first);
	const answers: ('first' | 'second')[] = [];
	let shown: App[] = [];
	const list = new ReplicatedList<App>({
		load: async () => {
			const from = answers.shift() === 'first' ? first : second;
			return [...from].map(([host, groups]) => ({ host, groups }));
		},
		key: (a) => a.host,
		order: (a) => a.host,
		show: (items) => (shown = items),
		reload: () => void list.refresh()
	});
	return {
		list,
		answers,
		shown: () => Object.fromEntries(shown.map((a) => [a.host, a.groups.join()])),
		save: (host: string, groups: string[]) => {
			first.set(host, groups);
			return { host, groups };
		},
		remove: (host: string) => first.delete(host),
		sync: () => (second = new Map(first))
	};
}

describe('ReplicatedList', () => {
	beforeEach(() => vi.useFakeTimers({ now: Date.now() + 60_000 }));
	afterEach(async () => {
		await vi.advanceTimersByTimeAsync(10_000);
		vi.useRealTimers();
	});

	it('keeps a change when the other replica still answers with the old list', async () => {
		const s = setup();
		await s.list.refresh();
		s.list.put(s.save('b.example', ['everyone']));
		await s.list.refresh();
		expect(s.shown()).toEqual({ 'b.example': 'everyone', 'd.example': 'admin' });
		s.sync();
		await vi.advanceTimersByTimeAsync(3000);
		expect(s.shown()['b.example']).toBe('everyone');
	});

	it('ignores a list asked for before the change that arrives after it', async () => {
		const s = setup();
		await s.list.refresh();
		const slow = s.list.refresh();
		s.list.put(s.save('b.example', ['everyone']));
		await slow;
		expect(s.shown()['b.example']).toBe('everyone');
	});

	it('does not bring back what was removed, and puts new items where the server does', async () => {
		const s = setup();
		await s.list.refresh();
		s.remove('d.example');
		s.list.drop('d.example');
		s.list.put(s.save('c.example', []), s.save('a.example', []));
		await s.list.refresh();
		expect(Object.keys(s.shown())).toEqual(['a.example', 'b.example', 'c.example']);
	});

	it('shows what the server has once every replica knows', async () => {
		const s = setup();
		await s.list.refresh();
		s.list.put(s.save('b.example', ['everyone']));
		s.save('b.example', ['somebody else changed it']);
		s.sync();
		await vi.advanceTimersByTimeAsync(3000);
		expect(s.shown()['b.example']).toBe('somebody else changed it');
	});

	it('asks until something the server returned nothing for is there', async () => {
		const s = setup();
		await s.list.refresh();
		s.save('new.example', []);
		s.answers.push('second', 'second', 'first');
		const done = s.list.added();
		await vi.advanceTimersByTimeAsync(1000);
		await done;
		expect(s.shown()).toHaveProperty(['new.example']);
	});

	it('asks again on a page opened right after a change elsewhere', async () => {
		const one = setup();
		await one.list.refresh();
		one.list.put(one.save('b.example', ['everyone']));
		const two = setup();
		await two.list.refresh();
		expect(two.shown()['b.example']).toBe('');
		two.save('b.example', ['everyone']);
		two.sync();
		await vi.advanceTimersByTimeAsync(3000);
		expect(two.shown()['b.example']).toBe('everyone');
	});
});
