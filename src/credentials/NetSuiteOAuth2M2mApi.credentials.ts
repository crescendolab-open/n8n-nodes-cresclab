import type {
	ICredentialDataDecryptedObject,
	IDataObject,
	ICredentialTestRequest,
	ICredentialType,
	IHttpRequestHelper,
	IHttpRequestOptions,
	INodeProperties,
} from 'n8n-workflow';

import {
	buildClientAssertion,
	buildTokenRequestBody,
	credentialFingerprint,
	isM2mAlgorithm,
	netsuiteTokenUrl,
	type M2mAlgorithm,
	type M2mSettings,
} from '../netsuite/oauth2M2m';
import {
	assertCertificateChecked,
	assertNetSuiteDestination,
	keepCredentialsOnOrigin,
	resolveTargetUrl,
	withAuthorization,
} from '../netsuite/url';

const LABEL = 'NetSuite OAuth2 M2M';
const DOCS_URL = 'https://github.com/crescendolab-open/n8n-nodes-cresclab#netsuite-oauth2-m2m-api';

/**
 * NetSuite OAuth 2.0 client credentials (machine-to-machine) grant.
 *
 * `preAuthentication` signs a JWT with the certificate's private key and trades it
 * for a 60-minute access token, which n8n stores in the hidden expirable `accessToken`
 * field with its expiry and a fingerprint of the settings. `authenticate` adds the
 * Bearer header. A token is renewed before it is sent if it is missing, has two
 * minutes or less left, or was minted for other settings; a NetSuite 401 on a fresh
 * token is not retried. See the comment on `preAuthentication`.
 */
export class NetSuiteOAuth2M2mApi implements ICredentialType {
	name = 'netSuiteOAuth2M2mApi';

	displayName = 'NetSuite OAuth2 M2M API';

	documentationUrl = DOCS_URL;

	httpRequestNode = {
		name: 'NetSuite',
		docsUrl: DOCS_URL,
		apiBaseUrlPlaceholder: 'https://<account-id>.suitetalk.api.netsuite.com/services/rest/',
	};

	properties: INodeProperties[] = [
		{
			displayName: 'Account ID',
			name: 'accountId',
			type: 'string',
			default: '',
			required: true,
			placeholder: '1234567 or 1234567_SB1',
			description: 'NetSuite account ID. Either 1234567_SB1 or 1234567-sb1 works.',
		},
		{
			displayName: 'Client ID',
			name: 'clientId',
			type: 'string',
			default: '',
			required: true,
			description: 'Client ID of the integration record that has the Client Credentials (M2M) grant',
		},
		{
			displayName: 'Certificate ID',
			name: 'certificateId',
			type: 'string',
			default: '',
			required: true,
			description: 'Certificate ID shown on the OAuth 2.0 Client Credentials (M2M) Setup page',
		},
		{
			displayName: 'Private Key',
			name: 'privateKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
			description:
				'PEM private key of the certificate uploaded to NetSuite. Line breaks may be flattened when pasted.',
		},
		{
			displayName: 'Algorithm',
			name: 'algorithm',
			type: 'options',
			options: [
				{ name: 'ES256 (EC P-256 Key)', value: 'ES256' },
				{ name: 'PS256 (RSA Key)', value: 'PS256' },
			],
			default: 'ES256',
		},
		{
			displayName: 'Scopes',
			name: 'scopes',
			type: 'multiOptions',
			options: [
				{ name: 'REST Web Services', value: 'rest_webservices' },
				{ name: 'RESTlets', value: 'restlets' },
			],
			default: ['rest_webservices'],
			description: 'Must be scopes the integration record allows',
		},
		{
			displayName: 'Access Token',
			name: 'accessToken',
			type: 'hidden',
			// `password` makes n8n blank it in credential reads; hidden alone does not.
			typeOptions: { expirable: true, password: true },
			default: '',
		},
		// Written by preAuthentication next to the token. Declared because n8n drops
		// undeclared fields when it loads a stored credential.
		{
			displayName: 'Access Token Expires At',
			name: 'tokenExpiresAt',
			type: 'hidden',
			default: 0,
		},
		{
			displayName: 'Access Token Fingerprint',
			name: 'tokenFingerprint',
			type: 'hidden',
			default: '',
		},
	];

	// Own properties, not class methods: see the note on NetSuiteTbaApi.authenticate.
	//
	// n8n 2.49.8 calls preAuthentication when `accessToken` is empty and again after a failed
	// request: on the legacy path the stock HTTP Request node uses, after ANY error, and it
	// resends the request whenever the returned data holds `accessToken`; the newer path
	// resends after a 401 regardless. So:
	// - `authenticate` refuses to send a missing, expiring or mismatched token, with a
	//   401-shaped error before anything goes out, which makes n8n mint and send once;
	// - preAuthentication keeps a fresh token for the same settings (returns no token), so
	//   a request that failed for another reason surfaces its own error;
	// - `authenticate` lets each request object out once, whatever its method or token:
	//   the legacy path resends after any failure once a new token comes back, the newer
	//   path after its retry status even with the same token, and a timeout after a
	//   NetSuite write (or a RESTlet GET with side effects) must not replay it. SuiteQL
	//   queries are the exception: they only read, so a resend is harmless and n8n can
	//   report its own authentication error for them (the credential Test is one). This
	//   covers n8n's authentication retry only, not the node's Retry On Fail setting.
	preAuthentication = async function (
		this: IHttpRequestHelper,
		credentials: ICredentialDataDecryptedObject,
	): Promise<IDataObject> {
		const settings = readSettings(credentials);
		const fingerprint = credentialFingerprint(settings);
		if (freshToken(credentials, fingerprint) !== undefined) return {};

		const tokenUrl = netsuiteTokenUrl(settings.accountId);
		const assertion = buildClientAssertion(settings);
		let response: unknown;
		try {
			response = await this.helpers.httpRequest({
				method: 'POST',
				url: tokenUrl,
				// A string body with an explicit Content-Type is sent as is. n8n 2.49.8 drops
				// a URLSearchParams body that has no Content-Type header.
				headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
				body: buildTokenRequestBody(assertion),
				json: true,
				// A 307/308 would resend the form, assertion included, to another place.
				disableFollowRedirect: true,
			});
		} catch (error) {
			// No `cause`: the request inside the error holds the signed assertion.
			// oxlint-disable-next-line eslint/preserve-caught-error
			throw new Error(`${LABEL}: token request failed${describeTokenError(error, assertion)}`);
		}

		const token = field(response, 'access_token');
		if (typeof token !== 'string' || token === '') {
			throw new Error(`${LABEL}: NetSuite answered the token request with no access token`);
		}
		const rawExpiresIn = field(response, 'expires_in');
		const expiresIn =
			typeof rawExpiresIn === 'string' && /^\d+$/.test(rawExpiresIn) ? Number(rawExpiresIn) : rawExpiresIn;
		const lifetimeSeconds =
			typeof expiresIn === 'number' && expiresIn > 0 ? Math.min(expiresIn, MAX_TOKEN_SECONDS) : MAX_TOKEN_SECONDS;
		return {
			accessToken: token,
			tokenExpiresAt: Date.now() + lifetimeSeconds * 1000,
			tokenFingerprint: fingerprint,
		};
	};

	authenticate = async (
		credentials: ICredentialDataDecryptedObject,
		requestOptions: IHttpRequestOptions,
	): Promise<IHttpRequestOptions> => {
		const settings = readSettings(credentials);
		const url = resolveTargetUrl(requestOptions, LABEL);
		assertNetSuiteDestination(url, settings.accountId, LABEL);
		assertCertificateChecked(requestOptions, LABEL);
		const accessToken = freshToken(credentials, credentialFingerprint(settings));
		if (accessToken === undefined) {
			// Shaped as a 401 so both of n8n's request paths mint a token and send once.
			throw Object.assign(
				new Error(
					`${LABEL}: the credential needs a new access token (none cached, about to expire, or minted for other settings)`,
				),
				{ response: { status: 401 } },
			);
		}
		if (sentOnce.has(requestOptions) && !isSuiteQlQuery(url)) {
			const method = (requestOptions.method ?? 'GET').toUpperCase();
			throw new Error(
				`${LABEL}: not resending this ${method} request. Its first attempt failed after it was sent and may have taken effect in NetSuite. Check NetSuite for the original operation and retry only once you know it did not.`,
			);
		}
		keepCredentialsOnOrigin(requestOptions);
		requestOptions.headers = withAuthorization(requestOptions.headers, `Bearer ${accessToken}`);
		sentOnce.add(requestOptions);
		return requestOptions;
	};

	test: ICredentialTestRequest = {
		request: {
			baseURL:
				'={{ "https://" + $credentials.accountId.trim().toLowerCase().replace(/_/g, "-") + ".suitetalk.api.netsuite.com" }}',
			url: '/services/rest/query/v1/suiteql',
			method: 'POST',
			headers: { Prefer: 'transient' },
			body: { q: 'SELECT 1 AS ok FROM DUAL' },
		},
	};
}

/**
 * Request objects this credential has let through. n8n resends the same object after a
 * failure; pagination and other items get new objects.
 */
const sentOnce = new WeakSet<object>();

/** SuiteQL only runs SELECT statements, so resending a query cannot change NetSuite data. */
function isSuiteQlQuery(url: URL): boolean {
	return url.hostname.endsWith('.suitetalk.api.netsuite.com') && url.pathname === '/services/rest/query/v1/suiteql';
}

/** NetSuite documents a 60-minute access token. */
const MAX_TOKEN_SECONDS = 3600;
/** Treat a token as expired this long before NetSuite does. */
const REFRESH_MARGIN_MS = 120_000;

function readSettings(credentials: ICredentialDataDecryptedObject): M2mSettings {
	return {
		accountId: requireString(credentials, 'accountId'),
		clientId: requireString(credentials, 'clientId'),
		certificateId: requireString(credentials, 'certificateId'),
		privateKey: requireString(credentials, 'privateKey'),
		algorithm: readAlgorithm(credentials.algorithm),
		scopes: readScopes(credentials.scopes),
	};
}

/** The cached token, if it was minted for these exact settings and outlives the margin. */
function freshToken(credentials: ICredentialDataDecryptedObject, fingerprint: string): string | undefined {
	const { accessToken, tokenExpiresAt, tokenFingerprint } = credentials;
	const fresh =
		tokenFingerprint === fingerprint &&
		typeof tokenExpiresAt === 'number' &&
		tokenExpiresAt - Date.now() > REFRESH_MARGIN_MS;
	return fresh && typeof accessToken === 'string' && accessToken !== '' ? accessToken : undefined;
}

function requireString(credentials: ICredentialDataDecryptedObject, key: string): string {
	const value = credentials[key];
	if (typeof value !== 'string' || value.trim() === '') {
		throw new Error(`${LABEL} credential: "${key}" is empty`);
	}
	return value.trim();
}

function readAlgorithm(value: unknown): M2mAlgorithm {
	if (!isM2mAlgorithm(value)) throw new Error(`${LABEL} credential: "algorithm" must be ES256 or PS256`);
	return value;
}

function readScopes(value: unknown): string[] {
	const scopes = typeof value === 'string' ? [value] : Array.isArray(value) ? value : [];
	return scopes.filter((scope): scope is string => typeof scope === 'string' && scope !== '');
}

/** RFC 6749 §5.2 error codes are lower-case ASCII words. */
const OAUTH_ERROR_CODE = /^[a-z_]{1,64}$/;
/** Node network error codes such as ENOTFOUND or ETIMEDOUT. */
const NETWORK_ERROR_CODE = /^E[A-Z_]{2,40}$/;
/** Anything shaped like a JWT, in case NetSuite echoes one. */
const JWT_LIKE = /[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g;
const MAX_DESCRIPTION = 200;

/**
 * ` (400): invalid_grant - <description>` from an axios-style error. Keeps only the
 * status, an OAuth error code, and NetSuite's description with the assertion (or
 * anything JWT-shaped) removed and capped; for a network failure, only its code.
 */
function describeTokenError(error: unknown, assertion: string): string {
	const response = field(error, 'response');
	if (response === undefined) {
		const code = field(error, 'code');
		return typeof code === 'string' && NETWORK_ERROR_CODE.test(code) ? `: ${code}` : '';
	}
	const status = field(response, 'status') ?? field(response, 'statusCode');
	const body = field(response, 'data') ?? field(response, 'body');
	const code = field(body, 'error');
	const description = field(body, 'error_description');
	const parts: string[] = [];
	if (typeof code === 'string' && OAUTH_ERROR_CODE.test(code)) parts.push(code);
	if (typeof description === 'string' && description !== '') {
		const cleaned = description.replaceAll(assertion, '[redacted]').replace(JWT_LIKE, '[redacted]');
		parts.push(cleaned.length > MAX_DESCRIPTION ? `${cleaned.slice(0, MAX_DESCRIPTION)}…` : cleaned);
	}
	return `${typeof status === 'number' ? ` (${status})` : ''}${parts.length ? `: ${parts.join(' - ')}` : ''}`;
}

/** Reads one property of an unknown value, if it is an object that has it. */
function field(value: unknown, key: string): unknown {
	if (typeof value !== 'object' || value === null) return undefined;
	return Object.getOwnPropertyDescriptor(value, key)?.value;
}
