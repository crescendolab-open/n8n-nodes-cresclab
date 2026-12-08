import { createHmac, randomBytes } from 'node:crypto';

import { resolveTargetUrl, type SignableRequest } from './url';

const LABEL = 'NetSuite TBA';

/** NetSuite Token-Based Authentication (OAuth 1.0a) credentials. */
export interface TbaCredentials {
	accountId: string;
	consumerKey: string;
	consumerSecret: string;
	tokenId: string;
	tokenSecret: string;
}

/** `1234567-sb1` → `1234567_SB1`, the form NetSuite expects in the OAuth `realm`. */
export function netsuiteRealm(accountId: string): string {
	return accountId.trim().toUpperCase().replaceAll('-', '_');
}

/**
 * The URL that will actually be sent, with `qs` folded into its query string,
 * so the signature covers every query parameter the server will see.
 */
export function resolveRequestUrl(request: SignableRequest): URL {
	const url = resolveTargetUrl(request, LABEL);
	for (const [key, value] of Object.entries(request.qs ?? {})) {
		if (value === undefined) continue;
		// n8n serializes params with qs.stringify, which sends null as an empty value.
		if (value === null) {
			url.searchParams.append(key, '');
			continue;
		}
		if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
			throw new Error(
				`${LABEL}: query parameter "${key}" is an array or object, which this credential cannot sign. Pass it as a plain string.`,
			);
		}
		url.searchParams.append(key, String(value));
	}
	for (const key of url.searchParams.keys()) {
		// RFC 5849 §3.4.1.3.1: OAuth protocol parameters belong in the header, once.
		if (key.startsWith('oauth_')) {
			throw new Error(`${LABEL}: query parameter "${key}" is reserved for the OAuth header.`);
		}
	}
	return url;
}

/** RFC 3986 percent-encoding, as OAuth 1.0a (RFC 5849 §3.6) requires. */
function percentEncode(value: string): string {
	return encodeURIComponent(value).replace(
		/[!'()*]/g,
		(char) => '%' + char.charCodeAt(0).toString(16).toUpperCase(),
	);
}

export interface AuthorizationInput {
	method: string;
	url: URL;
	credentials: TbaCredentials;
	/** Injected for deterministic tests; random when omitted. */
	nonce?: string;
	/** Unix seconds as a string; current time when omitted. */
	timestamp?: string;
}

/** Builds the `Authorization: OAuth ...` header for one NetSuite request. */
export function buildAuthorizationHeader(input: AuthorizationInput): string {
	const { credentials, url } = input;
	const method = input.method.toUpperCase();

	const oauthParams: Record<string, string> = {
		oauth_consumer_key: credentials.consumerKey,
		oauth_nonce: input.nonce ?? randomBytes(16).toString('hex'),
		oauth_signature_method: 'HMAC-SHA256',
		oauth_timestamp: input.timestamp ?? String(Math.floor(Date.now() / 1000)),
		oauth_token: credentials.tokenId,
		oauth_version: '1.0',
	};

	const normalized = [...url.searchParams, ...Object.entries(oauthParams)]
		.map(([key, value]) => [percentEncode(key), percentEncode(value)] as const)
		.toSorted(([ak, av], [bk, bv]) => (ak === bk ? compare(av, bv) : compare(ak, bk)))
		.map(([key, value]) => `${key}=${value}`)
		.join('&');

	const baseUrl = `${url.protocol}//${url.host}${url.pathname}`;
	const signatureBase = [method, percentEncode(baseUrl), percentEncode(normalized)].join('&');
	const signingKey = `${percentEncode(credentials.consumerSecret)}&${percentEncode(credentials.tokenSecret)}`;
	const signature = createHmac('sha256', signingKey).update(signatureBase).digest('base64');

	const headerParams = { ...oauthParams, oauth_signature: signature };
	const fields = Object.entries(headerParams).map(
		([key, value]) => `${percentEncode(key)}="${percentEncode(value)}"`,
	);
	return `OAuth realm="${percentEncode(netsuiteRealm(credentials.accountId))}", ${fields.join(', ')}`;
}

function compare(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}
