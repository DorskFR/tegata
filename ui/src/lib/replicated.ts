/** Any replica may answer, and one learns of another's changes only every 2 seconds. */
const SETTLE_MS = 2500;
const ASK_AGAIN_MS = 400;

/** Until when a list may come from a replica that missed a change. Shared: pages come and go. */
let settledAt = 0;

/**
 * A list from the server that shows a change at once: what the change returned is put in, and
 * a list that may be older than the change never replaces it.
 */
export class ReplicatedList<T> {
	#items: T[] | null = null;
	#timer: ReturnType<typeof setTimeout> | undefined;

	constructor(
		private readonly from: {
			load: () => Promise<T[]>;
			key: (item: T) => string;
			/** What the server sorts by; without it a new item goes last. */
			order?: (item: T) => string;
			show: (items: T[]) => void;
			/** Loads again, with the page's own error handling. */
			reload: () => void;
		}
	) {}

	#show(items: T[]) {
		this.#items = items;
		this.from.show(items);
	}

	#askLater() {
		clearTimeout(this.#timer);
		const wait = settledAt - Date.now();
		if (wait > 0) this.#timer = setTimeout(this.from.reload, wait);
	}

	#changed() {
		settledAt = Date.now() + SETTLE_MS;
		this.#askLater();
	}

	async refresh(): Promise<void> {
		const asked = Date.now();
		const items = await this.from.load();
		if (asked >= settledAt) return this.#show(items);
		if (this.#items === null) this.#show(items);
		this.#askLater();
	}

	put(...items: T[]) {
		const { key, order } = this.from;
		const next = [...(this.#items ?? [])];
		for (const item of items) {
			const at = next.findIndex((old) => key(old) === key(item));
			if (at < 0) next.push(item);
			else next[at] = item;
		}
		if (order) next.sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : 0));
		this.#show(next);
		this.#changed();
	}

	drop(key: string) {
		this.#show((this.#items ?? []).filter((item) => this.from.key(item) !== key));
		this.#changed();
	}

	/** After adding something the server returned nothing for: asks until a new item is there. */
	async added(): Promise<void> {
		const known = new Set(this.#items?.map(this.from.key));
		this.#changed();
		while (Date.now() < settledAt) {
			const items = await this.from.load();
			if (items.some((item) => !known.has(this.from.key(item)))) return this.#show(items);
			await new Promise((resolve) => setTimeout(resolve, ASK_AGAIN_MS));
		}
		await this.refresh();
	}

	stop() {
		clearTimeout(this.#timer);
	}
}
