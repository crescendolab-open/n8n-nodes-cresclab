import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

const manifest = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8')) as {
	peerDependencies?: Record<string, string>;
	peerDependenciesMeta?: Record<string, { optional?: boolean }>;
	n8n?: { credentials?: string[] };
};

describe('package.json', () => {
	// npm installs required peers. The Helm chart installs this package with a plain
	// `npm install` on every pod start, so a required n8n-workflow peer pulled in about
	// 100 unpinned packages that the compiled code never loads.
	it('marks every peer dependency optional so npm does not install it', () => {
		const required = Object.keys(manifest.peerDependencies ?? {}).filter(
			(name) => manifest.peerDependenciesMeta?.[name]?.optional !== true,
		);
		expect(required).toEqual([]);
	});

	it('registers every credential source file with n8n', () => {
		const sources = readdirSync(join(__dirname, '..', 'src', 'credentials'))
			.filter((file) => file.endsWith('.credentials.ts'))
			.map((file) => `dist/credentials/${file.replace(/\.ts$/, '.js')}`)
			.toSorted();
		expect([...(manifest.n8n?.credentials ?? [])].toSorted()).toEqual(sources);
	});
});
