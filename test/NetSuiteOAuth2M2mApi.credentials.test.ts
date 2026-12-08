import { generateKeyPairSync } from 'node:crypto';

import { jwtVerify } from 'jose';
import type { IHttpRequestHelper, IHttpRequestOptions } from 'n8n-workflow';
import { describe, expect, it } from 'vitest';

import { NetSuiteOAuth2M2mApi } from '../src/credentials/NetSuiteOAuth2M2mApi.credentials';
import { credentialFingerprint } from '../src/netsuite/oauth2M2m';

// Fake fixtures only: the key is generated per run, IDs are made up.
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const credentials = {
	accountId: '1234567_SB1',
	clientId: 'client-fake',
	certificateId: 'cert-fake',
	privateKey: ec.privateKey.export({ type: 'pkcs8', format: 'pem' }),
	algorithm: 'ES256',
	scopes: ['rest_webservices'],
	accessToken: '',
};
const fingerprint = credentialFingerprint({
	accountId: credentials.accountId,
	clientId: credentials.clientId,
	certificateId: credentials.certificateId,
	privateKey: credentials.privateKey,
	algorithm: 'ES256',
	scopes: credentials.scopes,
});
/** A cached token minted for exactly these settings, valid for another 30 minutes. */
const cached = {
	...credentials,
	accessToken: 'token-cached',
	tokenExpiresAt: Date.now() + 30 * 60_000,
	tokenFingerprint: fingerprint,
};
const host = 'https://1234567-sb1.suitetalk.api.netsuite.com';
const tokenUrl = `${host}/services/rest/auth/oauth2/v1/token`;

/** A stand-in for the `this` n8n binds to preAuthentication: records requests, returns a canned reply. */
function fakeHelper(reply: () => unknown): { helper: IHttpRequestHelper; requests: IHttpRequestOptions[] } {
	const requests: IHttpRequestOptions[] = [];
	const helper = {
		helpers: {
			httpRequest: async (options: IHttpRequestOptions) => {
				requests.push(options);
				return reply();
			},
		},
	};
	return { helper, requests };
}

const okToken = () => ({ access_token: 'token-new', expires_in: 3600, token_type: 'Bearer' });

async function caught(promise: Promise<unknown>): Promise<Error & { response?: { status?: number } }> {
	try {
		await promise;
	} catch (error) {
		return error as Error & { response?: { status?: number } };
	}
	throw new Error('expected a rejection');
}

describe('NetSuiteOAuth2M2mApi credential', () => {
	const credential = new NetSuiteOAuth2M2mApi();

	it('declares the M2M fields and keeps the cached token hidden, expirable and redacted', () => {
		const byName = Object.fromEntries(credential.properties.map((p) => [p.name, p]));
		expect(Object.keys(byName)).toEqual([
			'accountId',
			'clientId',
			'certificateId',
			'privateKey',
			'algorithm',
			'scopes',
			'accessToken',
			'tokenExpiresAt',
			'tokenFingerprint',
		]);
		// n8n keeps only declared fields when it loads a stored credential, so the expiry and
		// fingerprint written next to the token must be declared or the cache never hits.
		expect(byName.tokenExpiresAt!.type).toBe('hidden');
		expect(byName.tokenFingerprint!.type).toBe('hidden');
		expect(credential.properties.filter((p) => p.typeOptions?.expirable)).toHaveLength(1);
		expect(byName.privateKey!.typeOptions?.password).toBe(true);
		expect(byName.accessToken!.type).toBe('hidden');
		expect(byName.accessToken!.typeOptions).toMatchObject({ expirable: true, password: true });
		expect(byName.algorithm!.default).toBe('ES256');
		expect(byName.scopes!.default).toEqual(['rest_webservices']);
	});

	describe('preAuthentication', () => {
		it('mints a token with a signed client assertion and records its expiry and settings', async () => {
			const { helper, requests } = fakeHelper(okToken);
			const before = Date.now();

			const output = await credential.preAuthentication.call(helper, credentials);

			expect(output).toEqual({
				accessToken: 'token-new',
				tokenExpiresAt: expect.any(Number) as number,
				tokenFingerprint: fingerprint,
			});
			expect(output.tokenExpiresAt).toBeGreaterThanOrEqual(before + 3600_000);
			expect(requests).toHaveLength(1);
			const request = requests[0]!;
			expect(request).toMatchObject({ method: 'POST', url: tokenUrl, disableFollowRedirect: true });
			expect(request.headers).toMatchObject({ 'Content-Type': 'application/x-www-form-urlencoded' });
			const body = new URLSearchParams(request.body as string);
			expect(body.get('grant_type')).toBe('client_credentials');
			const { payload } = await jwtVerify(body.get('client_assertion')!, ec.publicKey, {
				algorithms: ['ES256'],
				audience: tokenUrl,
				issuer: 'client-fake',
			});
			expect(payload.scope).toEqual(['rest_webservices']);
		});

		it('keeps a fresh token for the same settings, so n8n does not resend a request that failed for another reason', async () => {
			// n8n 2.49.8's legacy request path calls preAuthentication after any error and resends
			// only when it returns the token field. A timeout after a NetSuite write must not replay it.
			const { helper, requests } = fakeHelper(okToken);

			const output = await credential.preAuthentication.call(helper, cached);

			expect(output).toEqual({});
			expect(requests).toHaveLength(0);
		});

		it('mints a new token when the settings changed since the cached one was issued', async () => {
			const rotated = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({
				type: 'pkcs8',
				format: 'pem',
			});
			for (const changed of [
				{ ...cached, privateKey: rotated },
				{ ...cached, certificateId: 'cert-2' },
				{ ...cached, scopes: ['rest_webservices', 'restlets'] },
			]) {
				const { helper, requests } = fakeHelper(okToken);
				const output = await credential.preAuthentication.call(helper, changed);
				expect(output.accessToken).toBe('token-new');
				expect(requests).toHaveLength(1);
			}
		});

		it('mints a new token when the cached one expires within two minutes or has no expiry', async () => {
			for (const stale of [
				{ ...cached, tokenExpiresAt: Date.now() + 60_000 },
				(({ tokenExpiresAt: _gone, ...rest }) => rest)(cached),
				{ ...cached, tokenExpiresAt: 'soon' },
			]) {
				const { helper } = fakeHelper(okToken);
				expect((await credential.preAuthentication.call(helper, stale)).accessToken).toBe('token-new');
			}
		});

		it('caps the recorded lifetime at the 60 minutes NetSuite documents', async () => {
			const { helper } = fakeHelper(() => ({ access_token: 'token-new', expires_in: 86_400 }));
			const output = await credential.preAuthentication.call(helper, credentials);
			expect(output.tokenExpiresAt).toBeLessThanOrEqual(Date.now() + 3600_000);
		});

		it('reads expires_in sent as a numeric string', async () => {
			const { helper } = fakeHelper(() => ({ access_token: 'token-new', expires_in: '600' }));
			const output = await credential.preAuthentication.call(helper, credentials);
			expect(output.tokenExpiresAt).toBeLessThanOrEqual(Date.now() + 600_000);
		});

		it('accepts a single scope stored as a string', async () => {
			const { helper, requests } = fakeHelper(okToken);
			await credential.preAuthentication.call(helper, { ...credentials, scopes: 'restlets' });
			const jwt = new URLSearchParams(requests[0]!.body as string).get('client_assertion')!;
			const { payload } = await jwtVerify(jwt, ec.publicKey, { algorithms: ['ES256'] });
			expect(payload.scope).toEqual(['restlets']);
		});

		it('reports the NetSuite OAuth error with any echoed assertion removed', async () => {
			let assertion = '';
			const { helper } = fakeHelper(() => {
				throw Object.assign(new Error('Request failed with status code 400'), {
					response: { status: 400, data: { error: 'invalid_grant', error_description: `bad assertion ${assertion}` } },
				});
			});
			const original = helper.helpers.httpRequest;
			helper.helpers.httpRequest = async (options: IHttpRequestOptions) => {
				assertion = new URLSearchParams(options.body as string).get('client_assertion')!;
				return await original(options);
			};

			const error = await caught(credential.preAuthentication.call(helper, credentials));

			expect(error.message).toMatch(/token request failed \(400\): invalid_grant - bad assertion \[redacted\]/);
			expect(error.message).not.toContain(assertion.split('.')[1]!);
		});

		it('ignores an OAuth error code outside the OAuth alphabet and caps a long description', async () => {
			const { helper } = fakeHelper(() => {
				throw Object.assign(new Error('x'), {
					response: { status: 401, data: { error: '<script>', error_description: 'y'.repeat(1000) } },
				});
			});
			const error = await caught(credential.preAuthentication.call(helper, credentials));
			expect(error.message).not.toContain('<script>');
			expect(error.message.length).toBeLessThan(400);
		});

		it('names a network error by its code only', async () => {
			const { helper } = fakeHelper(() => {
				throw Object.assign(new Error('getaddrinfo ENOTFOUND secret-host'), { code: 'ENOTFOUND' });
			});
			const error = await caught(credential.preAuthentication.call(helper, credentials));
			expect(error.message).toMatch(/token request failed: ENOTFOUND$/);
		});

		it('fails when NetSuite answers without an access token', async () => {
			const { helper } = fakeHelper(() => ({ token_type: 'Bearer' }));
			await expect(credential.preAuthentication.call(helper, credentials)).rejects.toThrow(/no access token/);
		});
	});

	describe('authenticate', () => {
		it('sends the cached token as a Bearer header to the account host and never across origins', async () => {
			const options = {
				method: 'GET',
				uri: `${host}/services/rest/record/v1/salesOrder/42`,
				qs: { expandSubResources: 'true' },
				headers: { Accept: 'application/json', authorization: 'stale' },
				sendCredentialsOnCrossOriginRedirect: true,
			} as unknown as IHttpRequestOptions;

			const result = await credential.authenticate(cached, options);

			expect(result.headers).toEqual({ Accept: 'application/json', Authorization: 'Bearer token-cached' });
			expect(result.sendCredentialsOnCrossOriginRedirect).toBe(false);
		});

		it('also authenticates RESTlet calls and the credential-test shape', async () => {
			const restlet = await credential.authenticate(cached, {
				url: 'https://1234567-sb1.restlets.api.netsuite.com/app/site/hosting/restlet.nl',
			});
			expect(restlet.headers?.Authorization).toBe('Bearer token-cached');
			const test = await credential.authenticate(cached, { baseURL: host, url: '/services/rest/query/v1/suiteql' });
			expect(test.headers?.Authorization).toBe('Bearer token-cached');
		});

		it('refuses to send the token anywhere but the account hosts over https', async () => {
			for (const url of [
				'https://example.com/services/rest/x',
				'http://1234567-sb1.suitetalk.api.netsuite.com/x',
				'https://7654321.suitetalk.api.netsuite.com/x',
			]) {
				await expect(credential.authenticate(cached, { url })).rejects.toThrow(/NetSuite OAuth2 M2M: refusing/);
			}
			await expect(credential.authenticate(cached, { baseURL: host, url: '//example.com/x' })).rejects.toThrow(
				/network-path/,
			);
		});

		it('refuses requests that skip TLS certificate checks, in either request shape', async () => {
			await expect(
				credential.authenticate(cached, { url: `${host}/x`, skipSslCertificateValidation: true }),
			).rejects.toThrow(/certificate/);
			await expect(
				credential.authenticate(cached, { url: `${host}/x`, rejectUnauthorized: false } as unknown as IHttpRequestOptions),
			).rejects.toThrow(/certificate/);
			await expect(
				credential.authenticate(cached, {
					url: `${host}/x`,
					agentOptions: { rejectUnauthorized: false },
				}),
			).rejects.toThrow(/certificate/);
		});

		it('never sends a record request or a RESTlet call twice, with a renewed or the same token', async () => {
			// n8n 2.49.8 resends the same options object after a failure: the legacy path (stock HTTP
			// Request node) after ANY error once a new token comes back, the newer path after its
			// retry status even with the same token. The first attempt may have taken effect.
			const renewed = { ...cached, accessToken: 'token-renewed' };
			for (const [method, url] of [
				['POST', `${host}/services/rest/record/v1/salesOrder`],
				['PATCH', `${host}/services/rest/record/v1/salesOrder/1`],
				['GET', 'https://1234567-sb1.restlets.api.netsuite.com/app/site/hosting/restlet.nl?script=1'],
			] as const) {
				for (const second of [cached, renewed]) {
					const options: IHttpRequestOptions = { method, url };
					await credential.authenticate(cached, options);
					const error = await caught(credential.authenticate(second, options));
					expect(error.message).toMatch(new RegExp(`not resending this ${method} request`));
					expect(error.response).toBeUndefined();
				}
			}
		});

		it('lets n8n resend a SuiteQL query, which only reads, so NetSuite errors such as a 401 still show', async () => {
			for (const second of [cached, { ...cached, accessToken: 'token-renewed' }]) {
				const options: IHttpRequestOptions = { method: 'POST', baseURL: host, url: '/services/rest/query/v1/suiteql' };
				await credential.authenticate(cached, options);
				const again = await credential.authenticate(second, options);
				expect(again.headers?.Authorization).toBe(`Bearer ${second.accessToken}`);
			}
		});

		it('treats a separate request object as a new request', async () => {
			const write: IHttpRequestOptions = { method: 'POST', url: `${host}/services/rest/record/v1/salesOrder` };
			await credential.authenticate(cached, write);
			await expect(credential.authenticate(cached, { ...write })).resolves.toBeDefined();
		});

		it('still sends a write once after asking n8n for a token before the first attempt', async () => {
			const options: IHttpRequestOptions = { method: 'PATCH', url: `${host}/services/rest/record/v1/salesOrder/1` };
			await expect(credential.authenticate(credentials, options)).rejects.toThrow(/needs a new access token/);
			const sent = await credential.authenticate(cached, options);
			expect(sent.headers?.Authorization).toBe('Bearer token-cached');
		});

		it('asks n8n for a fresh token, as a 401, instead of sending a missing, expiring or mismatched one', async () => {
			for (const stale of [
				credentials,
				{ ...cached, tokenExpiresAt: Date.now() + 60_000 },
				{ ...cached, certificateId: 'cert-2' },
				{ ...cached, accountId: '7654321' },
			]) {
				const prefix = stale.accountId === '7654321' ? '7654321' : '1234567-sb1';
				const options: IHttpRequestOptions = { url: `https://${prefix}.suitetalk.api.netsuite.com/x` };
				const error = await caught(credential.authenticate(stale, options));
				expect(error.message).toMatch(/needs a new access token/);
				expect(error.response?.status).toBe(401);
				expect(options.headers).toBeUndefined();
			}
		});
	});

	it('keeps authenticate and preAuthentication as own properties so n8n sees them', () => {
		// See the matching TBA test: n8n 2.49.8 dropped a prototype `authenticate` from editor metadata.
		// oxlint-disable-next-line typescript/no-misused-spread -- intentional: own properties only
		const spread: Partial<NetSuiteOAuth2M2mApi> = { ...credential };
		expect(typeof spread.authenticate).toBe('function');
		expect(typeof spread.preAuthentication).toBe('function');
	});

	it('tests the connection with a SuiteQL query on the account host', () => {
		const request = credential.test.request;
		expect(request.method).toBe('POST');
		expect(request.url).toBe('/services/rest/query/v1/suiteql');
		expect(request.baseURL).toContain('$credentials.accountId');
		expect(request.headers).toMatchObject({ Prefer: 'transient' });
	});
});
