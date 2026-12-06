declare global {
	const __UI_VERSION__: string;

	namespace App {
		interface PageData {
			session?: import('#lib/api').Session;
		}
	}
}

export {};
