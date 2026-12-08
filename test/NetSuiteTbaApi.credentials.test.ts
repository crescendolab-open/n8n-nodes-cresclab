import { createHmac } from 'node:crypto';

import type { IHttpRequestOptions } from 'n8n-workflow';
import OAuth from 'oauth-1.0a';
import { describe, expect, it } from 'vitest';

import { NetSuiteTbaApi } from '../src/credentials/NetSuiteTbaApi.credentials';

// Fake fixtures only.
const credentials = {
	accountId: '1234567_SB1',
	consumerKey: 'ck-fake',
	consumerSecret: 'cs-fake',
	tokenId: 'ti-fake',
	tokenSecret: 'ts-fake',
};
const host = 'https://1234567-sb1.suitetalk.api.netsuite.com';

function parseHeader(header: string): Record<string, string> {
	const out: Record<string, string> = {};
	for (const part of header.replace(/^OAuth /, '').split(', ')) {
		const [, key, value] = /^([^=]+)="(.*)"$/.exec(part) ?? [];
		out[decodeURIComponent(key!)] = decodeURIComponent(value!);
	}
	return out;
}

function authHeader(options: IHttpRequestOptions): Record<string, string> {
	const value = options.headers?.Authorization;
	if (typeof value !== 'string') throw new Error('Authorization header missing');
	return parseHeader(value);
}

/** Recompute the signature with an independent library, reusing the header's nonce and timestamp. */
function expectedSignature(method: string, href: string, header: Record<string, string>): string {
	const oauth = new OAuth({
		consumer: { key: credentials.consumerKey, secret: credentials.consumerSecret },
		signature_method: 'HMAC-SHA256',
		hash_function: (base, key) => createHmac('sha256', key).update(base).digest('base64'),
	});
	oauth.getNonce = () => header.oauth_nonce!;
	oauth.getTimeStamp = () => Number(header.oauth_timestamp);
	return oauth.authorize({ url: href, method }, { key: credentials.tokenId, secret: credentials.tokenSecret })
		.oauth_signature;
}

describe('NetSuiteTbaApi credential', () => {
	const credential = new NetSuiteTbaApi();

	it('declares the five TBA fields and hides the secrets', () => {
		const byName = Object.fromEntries(credential.properties.map((p) => [p.name, p]));
		expect(Object.keys(byName)).toEqual([
			'accountId',
			'consumerKey',
			'consumerSecret',
			'tokenId',
			'tokenSecret',
		]);
		for (const name of ['consumerKey', 'consumerSecret', 'tokenId', 'tokenSecret']) {
			expect(byName[name]!.typeOptions?.password).toBe(true);
			expect(byName[name]!.required).toBe(true);
		}
	});

	it('signs the HTTP Request node shape (legacy uri + qs) over the final URL', async () => {
		const options = {
			method: 'GET',
			uri: `${host}/services/rest/record/v1/salesOrder/42`,
			qs: { expandSubResources: 'true' },
			headers: { Accept: 'application/json' },
		} as unknown as IHttpRequestOptions;

		const result = await credential.authenticate(credentials, options);

		const header = authHeader(result);
		expect(header.realm).toBe('1234567_SB1');
		expect(header.oauth_signature).toBe(
			expectedSignature('GET', `${host}/services/rest/record/v1/salesOrder/42?expandSubResources=true`, header),
		);
		expect(result.headers?.Accept).toBe('application/json');
	});

	it('signs the credential-test shape (baseURL + url) and defaults the method to GET', async () => {
		const options: IHttpRequestOptions = { baseURL: host, url: '/services/rest/record/v1/customer' };

		const result = await credential.authenticate(credentials, options);

		const header = authHeader(result);
		expect(header.oauth_signature).toBe(
			expectedSignature('GET', `${host}/services/rest/record/v1/customer`, header),
		);
	});

	it('uses a fresh nonce for every request', async () => {
		const first = authHeader(await credential.authenticate(credentials, { url: `${host}/services/rest/x` }));
		const second = authHeader(await credential.authenticate(credentials, { url: `${host}/services/rest/x` }));
		expect(first.oauth_nonce).not.toBe(second.oauth_nonce);
	});

	it('fails loudly when a credential field is empty', async () => {
		await expect(
			credential.authenticate({ ...credentials, tokenSecret: '  ' }, { url: `${host}/services/rest/x` }),
		).rejects.toThrow(/"tokenSecret" is empty/);
	});

	it('refuses to sign a request to a host outside the account', async () => {
		await expect(credential.authenticate(credentials, { url: 'https://example.com/services/rest/x' })).rejects.toThrow(
			/NetSuite TBA/,
		);
	});

	it('replaces an existing authorization header whatever its case', async () => {
		const result = await credential.authenticate(credentials, {
			url: `${host}/services/rest/x`,
			headers: { authorization: 'Bearer stale', Accept: 'application/json' },
		});
		expect(Object.keys(result.headers ?? {}).filter((key) => key.toLowerCase() === 'authorization')).toEqual([
			'Authorization',
		]);
		expect(result.headers?.Accept).toBe('application/json');
	});

	it('never lets the signed header follow a redirect to another origin', async () => {
		const result = await credential.authenticate(credentials, {
			url: `${host}/services/rest/x`,
			sendCredentialsOnCrossOriginRedirect: true,
		});
		expect(result.sendCredentialsOnCrossOriginRedirect).toBe(false);
	});

	it('keeps authenticate as an own property so n8n reports it to the editor', () => {
		// A prototype method went missing from n8n 2.49.8's editor metadata (observed), which
		// hides the credential from HTTP Request's `has:authenticate` picker. A spread copy
		// approximates that: it keeps own properties only.
		// oxlint-disable-next-line typescript/no-misused-spread -- intentional: own properties only
		const spread: Partial<NetSuiteTbaApi> = { ...credential };
		expect(typeof spread.authenticate).toBe('function');
	});

	it('tests the connection with a SuiteQL query on the account host', () => {
		const request = credential.test.request;
		expect(request.method).toBe('POST');
		expect(request.url).toBe('/services/rest/query/v1/suiteql');
		expect(request.baseURL).toContain('$credentials.accountId');
		expect(request.headers).toMatchObject({ Prefer: 'transient' });
	});
});
