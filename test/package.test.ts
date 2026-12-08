import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

const manifest = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8')) as {
	peerDependencies?: Record<string, string>;
	peerDependenciesMeta?: Record<string, { optional?: boolean }>;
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
});
