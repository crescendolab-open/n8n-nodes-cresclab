import { createHmac } from 'node:crypto';

import OAuth from 'oauth-1.0a';
import { describe, expect, it } from 'vitest';

import {
	buildAuthorizationHeader,
	netsuiteRealm,
	resolveRequestUrl,
	type TbaCredentials,
} from '../src/netsuite/oauth1';
import { assertNetSuiteDestination, netsuiteRestHost } from '../src/netsuite/url';

// Fake fixtures only. Never put real account IDs or keys here.
const credentials: TbaCredentials = {
	accountId: '1234567_SB1',
	consumerKey: 'ck-0000000000000000000000000000000000000000000000000000000000000000',
	consumerSecret: 'cs-1111111111111111111111111111111111111111111111111111111111111111',
	tokenId: 'ti-2222222222222222222222222222222222222222222222222222222222222222',
	tokenSecret: 'ts-3333333333333333333333333333333333333333333333333333333333333333',
};

const nonce = 'abcdef0123456789abcd';
const timestamp = '1765180800';

function parseHeader(header: string): Record<string, string> {
	expect(header.startsWith('OAuth ')).toBe(true);
	const out: Record<string, string> = {};
	for (const part of header.slice('OAuth '.length).split(', ')) {
		const match = /^([^=]+)="(.*)"$/.exec(part);
		if (!match) throw new Error(`Malformed header part: ${part}`);
		out[decodeURIComponent(match[1]!)] = decodeURIComponent(match[2]!);
	}
	return out;
}

/** Independent OAuth 1.0a implementation used as the test oracle. */
function oracle(method: string, url: string): Record<string, string> {
	const oauth = new OAuth({
		consumer: { key: credentials.consumerKey, secret: credentials.consumerSecret },
		signature_method: 'HMAC-SHA256',
		hash_function: (base, key) => createHmac('sha256', key).update(base).digest('base64'),
		realm: netsuiteRealm(credentials.accountId),
	});
	oauth.getNonce = () => nonce;
	oauth.getTimeStamp = () => Number(timestamp);
	const data = oauth.authorize(
		{ url, method },
		{ key: credentials.tokenId, secret: credentials.tokenSecret },
	);
	return parseHeader(oauth.toHeader(data).Authorization);
}

function signatureFor(href: string): string | undefined {
	return parseHeader(
		buildAuthorizationHeader({ method: 'GET', url: new URL(href), credentials, nonce, timestamp }),
	).oauth_signature;
}

describe('netsuiteRealm', () => {
	it('upper-cases the account ID and uses underscores', () => {
		expect(netsuiteRealm('1234567-sb1')).toBe('1234567_SB1');
		expect(netsuiteRealm(' 1234567 ')).toBe('1234567');
	});
});

describe('netsuiteRestHost', () => {
	it('lower-cases the account ID and uses hyphens', () => {
		expect(netsuiteRestHost('1234567_SB1')).toBe('1234567-sb1.suitetalk.api.netsuite.com');
	});
});

describe('resolveRequestUrl', () => {
	const host = 'https://1234567-sb1.suitetalk.api.netsuite.com';

	it('uses the legacy uri and folds qs into the query (HTTP Request node shape)', () => {
		const url = resolveRequestUrl({
			uri: `${host}/services/rest/record/v1/salesOrder/42?expandSubResources=true`,
			qs: { fields: 'item', limit: 5 },
		});
		expect(url.origin + url.pathname).toBe(`${host}/services/rest/record/v1/salesOrder/42`);
		expect([...url.searchParams]).toEqual([
			['expandSubResources', 'true'],
			['fields', 'item'],
			['limit', '5'],
		]);
	});

	it('joins baseURL and url (credential test and helper shape)', () => {
		const url = resolveRequestUrl({ baseURL: host, url: '/services/rest/query/v1/suiteql' });
		expect(url.href).toBe(`${host}/services/rest/query/v1/suiteql`);
	});

	it('accepts an absolute url without baseURL', () => {
		const url = resolveRequestUrl({ url: `${host}/services/rest/query/v1/suiteql?limit=10` });
		expect(url.searchParams.get('limit')).toBe('10');
	});

	it('skips undefined qs values but keeps null as an empty value, as n8n sends it', () => {
		// n8n 2.49.8 serializes params with qs.stringify, which sends { b: null } as `b=`.
		const url = resolveRequestUrl({ uri: `${host}/x`, qs: { a: undefined, b: null, c: false } });
		expect([...url.searchParams]).toEqual([
			['b', ''],
			['c', 'false'],
		]);
	});

	it('falls back to baseURL + url when uri is empty', () => {
		const url = resolveRequestUrl({ uri: '', baseURL: host, url: '/services/rest/x' });
		expect(url.href).toBe(`${host}/services/rest/x`);
	});

	it('accepts uri and url together only when they agree', () => {
		expect(resolveRequestUrl({ uri: `${host}/x`, url: `${host}/x` }).href).toBe(`${host}/x`);
		// n8n's transport sends to `url` when both are set, so a mismatch must not be signed.
		expect(() => resolveRequestUrl({ uri: `${host}/x`, url: 'https://example.com/x' })).toThrow(/uri.*url/);
		// An empty url still wins in n8n (`url ?? uri`) and resolves to baseURL, not to uri.
		expect(() => resolveRequestUrl({ baseURL: host, url: '', uri: 'https://example.com/x' })).toThrow(/uri.*url/);
	});

	it('rejects network-path references, which the transport sends to another host', () => {
		expect(() => resolveRequestUrl({ baseURL: host, url: '//example.com/x' })).toThrow(/network-path/);
		expect(() => resolveRequestUrl({ uri: '//example.com/x' })).toThrow(/network-path/);
	});

	it('rejects OAuth protocol parameters in the URL or qs', () => {
		expect(() => resolveRequestUrl({ uri: `${host}/x?oauth_signature=abc` })).toThrow(/"oauth_signature"/);
		expect(() => resolveRequestUrl({ uri: `${host}/x`, qs: { oauth_nonce: 'n' } })).toThrow(/"oauth_nonce"/);
	});

	it('rejects array and object qs values instead of signing them wrongly', () => {
		expect(() => resolveRequestUrl({ uri: `${host}/x`, qs: { a: [1, 2] } })).toThrow(/query parameter "a"/);
		expect(() => resolveRequestUrl({ uri: `${host}/x`, qs: { a: { b: 1 } } })).toThrow(/query parameter "a"/);
	});

	it('throws when no URL is present', () => {
		expect(() => resolveRequestUrl({})).toThrow(/URL/);
	});
});

describe('buildAuthorizationHeader', () => {
	const host = 'https://1234567-sb1.suitetalk.api.netsuite.com';

	it.each([
		['POST', `${host}/services/rest/query/v1/suiteql`],
		['GET', `${host}/services/rest/record/v1/salesOrder/42?expandSubResources=true`],
		['PATCH', `${host}/services/rest/record/v1/salesOrder/42`],
		['GET', `${host}/services/rest/query/v1/suiteql?limit=1000&offset=0`],
		['GET', `${host}/services/rest/record/v1/customer?q=${encodeURIComponent("name START_WITH 'A* (b)!' ü")}`],
	])('matches the independent oracle for %s %s', (method, href) => {
		const header = buildAuthorizationHeader({
			method,
			url: new URL(href),
			credentials,
			nonce,
			timestamp,
		});
		expect(parseHeader(header)).toEqual(oracle(method, href));
	});

	it('puts the NetSuite realm first and uses HMAC-SHA256', () => {
		const header = buildAuthorizationHeader({
			method: 'GET',
			url: new URL(`${host}/services/rest/record/v1/salesOrder/42`),
			credentials: { ...credentials, accountId: '1234567-sb1' },
			nonce,
			timestamp,
		});
		expect(header.startsWith('OAuth realm="1234567_SB1", ')).toBe(true);
		expect(parseHeader(header).oauth_signature_method).toBe('HMAC-SHA256');
	});

	it('signs a different signature when the query changes', () => {
		expect(signatureFor(`${host}/services/rest/query/v1/suiteql?limit=1`)).not.toBe(
			signatureFor(`${host}/services/rest/query/v1/suiteql?limit=2`),
		);
	});
});

describe('assertNetSuiteDestination', () => {
	it.each([
		'https://1234567-sb1.suitetalk.api.netsuite.com/services/rest/query/v1/suiteql',
		'https://1234567-SB1.restlets.api.netsuite.com/app/site/hosting/restlet.nl?script=1&deploy=1',
		'https://1234567-sb1.suitetalk.api.netsuite.com:443/services/rest/x',
	])('accepts the account REST and RESTlet hosts: %s', (href) => {
		expect(() => assertNetSuiteDestination(new URL(href), '1234567_SB1', 'NetSuite TBA')).not.toThrow();
	});

	it.each([
		['plain HTTP', 'http://1234567-sb1.suitetalk.api.netsuite.com/services/rest/x'],
		['another account', 'https://7654321.suitetalk.api.netsuite.com/services/rest/x'],
		['an unrelated host', 'https://example.com/services/rest/x'],
		['a blob URL with an https origin', 'blob:https://1234567-sb1.suitetalk.api.netsuite.com/0000'],
		['a non-default port', 'https://1234567-sb1.suitetalk.api.netsuite.com:8443/services/rest/x'],
		['a look-alike host', 'https://1234567-sb1.suitetalk.api.netsuite.com.example.com/x'],
	])('refuses %s', (_label, href) => {
		expect(() => assertNetSuiteDestination(new URL(href), '1234567_SB1', 'NetSuite TBA')).toThrow(/NetSuite TBA/);
	});
});
