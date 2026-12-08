import { generateKeyPairSync } from 'node:crypto';

import { decodeProtectedHeader, jwtVerify } from 'jose';
import { describe, expect, it } from 'vitest';

import {
	buildClientAssertion,
	buildTokenRequestBody,
	credentialFingerprint,
	netsuiteTokenUrl,
	type ClientAssertionInput,
} from '../src/netsuite/oauth2M2m';

// Fake fixtures only: keys are generated per run, IDs are made up.
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const rsa = generateKeyPairSync('rsa', { modulusLength: 3072 });
const ecPem = ec.privateKey.export({ type: 'pkcs8', format: 'pem' });
const rsaPem = rsa.privateKey.export({ type: 'pkcs8', format: 'pem' });
const tokenUrl = 'https://1234567-sb1.suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token';

const base: ClientAssertionInput = {
	accountId: '1234567_SB1',
	clientId: 'client-fake',
	certificateId: 'cert-fake',
	privateKey: ecPem,
	algorithm: 'ES256',
	scopes: ['rest_webservices'],
	now: 1_800_000_000,
	jti: 'jti-fake',
};

function claims(jwt: string): { iat: number; jti: string } {
	return JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString()) as { iat: number; jti: string };
}

describe('netsuiteTokenUrl', () => {
	it('builds the account token endpoint from either account ID form', () => {
		expect(netsuiteTokenUrl('1234567_SB1')).toBe(tokenUrl);
		expect(netsuiteTokenUrl(' 1234567-sb1 ')).toBe(tokenUrl);
	});

	it('rejects account IDs that could reshape the host', () => {
		for (const bad of ['', 'evil.com/', 'a.b', '1234567@evil', '1234567:443', '1234567#x']) {
			expect(() => netsuiteTokenUrl(bad)).toThrow(/account ID/);
		}
	});
});

describe('buildClientAssertion', () => {
	it('signs an ES256 JWT that verifies with the certificate key and carries the NetSuite claims', async () => {
		const jwt = buildClientAssertion(base);

		expect(decodeProtectedHeader(jwt)).toEqual({ alg: 'ES256', typ: 'JWT', kid: 'cert-fake' });
		const { payload } = await jwtVerify(jwt, ec.publicKey, {
			algorithms: ['ES256'],
			currentDate: new Date(1_800_000_000 * 1000),
		});
		expect(payload).toEqual({
			iss: 'client-fake',
			scope: ['rest_webservices'],
			aud: tokenUrl,
			iat: 1_800_000_000,
			exp: 1_800_000_300,
			jti: 'jti-fake',
		});
	});

	it('signs a PS256 JWT with an RSA key', async () => {
		const jwt = buildClientAssertion({ ...base, algorithm: 'PS256', privateKey: rsaPem });

		expect(decodeProtectedHeader(jwt).alg).toBe('PS256');
		await expect(
			jwtVerify(jwt, rsa.publicKey, { algorithms: ['PS256'], currentDate: new Date(1_800_000_000 * 1000) }),
		).resolves.toBeDefined();
	});

	it('keeps the assertion lifetime under the 60 minutes NetSuite allows', () => {
		const [, payload] = buildClientAssertion(base).split('.');
		const lifetime = JSON.parse(Buffer.from(payload!, 'base64url').toString()) as { iat: number; exp: number };
		expect(lifetime.exp - lifetime.iat).toBeLessThan(3600);
	});

	it('uses a random jti and the current time when not injected', () => {
		const { now: _now, jti: _jti, ...live } = base;
		const first = claims(buildClientAssertion(live));
		const second = claims(buildClientAssertion(live));
		expect(first.jti).not.toBe(second.jti);
		expect(Math.abs(first.iat - Date.now() / 1000)).toBeLessThan(5);
	});

	it('accepts a key whose line breaks were flattened to spaces or escaped', async () => {
		for (const mangled of [ecPem.trim().replaceAll('\n', ' '), ecPem.trim().replaceAll('\n', '\\n')]) {
			const jwt = buildClientAssertion({ ...base, privateKey: mangled });
			await expect(
				jwtVerify(jwt, ec.publicKey, { algorithms: ['ES256'], currentDate: new Date(1_800_000_000 * 1000) }),
			).resolves.toBeDefined();
		}
	});

	it('finds the private key after other PEM blocks such as EC PARAMETERS or a certificate', async () => {
		const params = '-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n';
		const cert = '-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n';
		for (const bundle of [params + ecPem, cert + ecPem]) {
			const jwt = buildClientAssertion({ ...base, privateKey: bundle });
			await expect(
				jwtVerify(jwt, ec.publicKey, { algorithms: ['ES256'], currentDate: new Date(1_800_000_000 * 1000) }),
			).resolves.toBeDefined();
		}
	});

	it('refuses a key that does not match the algorithm', () => {
		expect(() => buildClientAssertion({ ...base, privateKey: rsaPem })).toThrow(/ES256 needs an EC P-256/);
		expect(() => buildClientAssertion({ ...base, algorithm: 'PS256' })).toThrow(/PS256 needs an RSA/);
		const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
			.privateKey.export({ type: 'pkcs8', format: 'pem' });
		expect(() => buildClientAssertion({ ...base, privateKey: p384 })).toThrow(/ES256 needs an EC P-256/);
	});

	it('reports an unreadable key without echoing it', () => {
		const garbage = '-----BEGIN PRIVATE KEY-----\nnot-a-key-SECRETVALUE\n-----END PRIVATE KEY-----';
		let message = '';
		try {
			buildClientAssertion({ ...base, privateKey: garbage });
		} catch (error) {
			message = (error as Error).message;
		}
		expect(message).toMatch(/private key/i);
		expect(message).not.toContain('SECRETVALUE');
	});

	it('refuses an unknown algorithm and an empty scope list', () => {
		expect(() => buildClientAssertion({ ...base, algorithm: 'RS256' as 'ES256' })).toThrow(/algorithm/);
		expect(() => buildClientAssertion({ ...base, scopes: [] })).toThrow(/scope/);
	});
});

describe('buildTokenRequestBody', () => {
	it('sends the client_credentials grant with the JWT bearer assertion and nothing else', () => {
		const body = new URLSearchParams(buildTokenRequestBody('a.b.c'));
		expect([...body]).toEqual([
			['grant_type', 'client_credentials'],
			['client_assertion_type', 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'],
			['client_assertion', 'a.b.c'],
		]);
	});
});

describe('credentialFingerprint', () => {
	const { now: _now, jti: _jti, ...inputs } = base;

	it('is stable for the same settings, whatever the PEM formatting', () => {
		expect(credentialFingerprint(inputs)).toBe(
			credentialFingerprint({ ...inputs, privateKey: ecPem.trim().replaceAll('\n', ' ') }),
		);
	});

	it('changes when the key, certificate, client, account, algorithm or scopes change', () => {
		const other = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({
			type: 'pkcs8',
			format: 'pem',
		});
		const original = credentialFingerprint(inputs);
		for (const changed of [
			{ ...inputs, privateKey: other },
			{ ...inputs, certificateId: 'cert-2' },
			{ ...inputs, clientId: 'client-2' },
			{ ...inputs, accountId: '7654321' },
			{ ...inputs, algorithm: 'PS256' as const, privateKey: rsaPem },
			{ ...inputs, scopes: ['rest_webservices', 'restlets'] },
		]) {
			expect(credentialFingerprint(changed)).not.toBe(original);
		}
	});

	it('treats the account ID forms as the same account', () => {
		expect(credentialFingerprint({ ...inputs, accountId: '1234567-sb1' })).toBe(credentialFingerprint(inputs));
	});

	it('is a hash that does not contain key material', () => {
		const fingerprint = credentialFingerprint(inputs);
		expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);
	});
});
