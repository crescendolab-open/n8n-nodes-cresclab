import { constants, createHash, createPrivateKey, createPublicKey, randomUUID, sign, type KeyObject } from 'node:crypto';

import { netsuiteRestHost } from './url';

const LABEL = 'NetSuite OAuth2 M2M';

/** RS256 is not offered: NetSuite dropped RSA PKCS#1 v1.5 signatures for M2M. */
export type M2mAlgorithm = 'ES256' | 'PS256';

export function isM2mAlgorithm(value: unknown): value is M2mAlgorithm {
	return value === 'ES256' || value === 'PS256';
}

export interface M2mSettings {
	accountId: string;
	/** Client ID of the integration record; the JWT issuer. */
	clientId: string;
	/** Certificate ID from the M2M setup page; the JWT key ID. */
	certificateId: string;
	/** PEM private key matching the uploaded certificate. */
	privateKey: string;
	algorithm: M2mAlgorithm;
	/** NetSuite scopes such as `rest_webservices` and `restlets`. */
	scopes: string[];
}

export interface ClientAssertionInput extends M2mSettings {
	/** Unix seconds; current time when omitted. Injected for deterministic tests. */
	now?: number;
	/** Random when omitted. */
	jti?: string;
}

/**
 * NetSuite requires `exp` less than 60 minutes after `iat`. The assertion is only
 * used once, to mint a 60-minute access token, so keep it short-lived.
 */
const ASSERTION_LIFETIME_SECONDS = 300;

/** `1234567_SB1` → `https://1234567-sb1.suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token`. */
export function netsuiteTokenUrl(accountId: string): string {
	const trimmed = accountId.trim();
	// Letters, digits, `_` and `-` only, so the ID cannot add a path, port, userinfo or another host.
	if (!/^[A-Za-z0-9_-]+$/.test(trimmed)) {
		throw new Error(`${LABEL}: the account ID must look like 1234567 or 1234567_SB1`);
	}
	return `https://${netsuiteRestHost(trimmed)}/services/rest/auth/oauth2/v1/token`;
}

/** Builds the signed JWT that NetSuite's client credentials grant takes as `client_assertion`. */
export function buildClientAssertion(input: ClientAssertionInput): string {
	if (!isM2mAlgorithm(input.algorithm)) {
		throw new Error(`${LABEL}: unsupported algorithm "${String(input.algorithm)}". Use ES256 or PS256.`);
	}
	if (input.scopes.length === 0) {
		throw new Error(`${LABEL}: choose at least one scope`);
	}
	const key = readPrivateKey(input.privateKey);
	assertKeyFitsAlgorithm(key, input.algorithm);

	const iat = input.now ?? Math.floor(Date.now() / 1000);
	const header = { alg: input.algorithm, typ: 'JWT', kid: input.certificateId };
	const payload = {
		iss: input.clientId,
		scope: input.scopes,
		aud: netsuiteTokenUrl(input.accountId),
		iat,
		exp: iat + ASSERTION_LIFETIME_SECONDS,
		jti: input.jti ?? randomUUID(),
	};
	const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
	const signature =
		input.algorithm === 'ES256'
			? // JOSE wants the raw r||s form (RFC 7518 §3.4), not node's default DER.
				sign('sha256', Buffer.from(signingInput), { key, dsaEncoding: 'ieee-p1363' })
			: // RFC 7518 §3.5: PS256 uses a salt as long as the SHA-256 digest.
				sign('sha256', Buffer.from(signingInput), {
					key,
					padding: constants.RSA_PKCS1_PSS_PADDING,
					saltLength: 32,
				});
	return `${signingInput}.${signature.toString('base64url')}`;
}

/**
 * A SHA-256 over everything a token was minted for: account, client, certificate,
 * algorithm, scopes and the public half of the key. A cached token is only reused
 * while this matches, so rotating the key or changing scopes takes effect at once.
 * It hashes the public key, never the private key.
 */
export function credentialFingerprint(settings: M2mSettings): string {
	const publicKey = createPublicKey(readPrivateKey(settings.privateKey)).export({ type: 'spki', format: 'der' });
	return createHash('sha256')
		.update(
			JSON.stringify([
				netsuiteTokenUrl(settings.accountId),
				settings.clientId,
				settings.certificateId,
				settings.algorithm,
				[...settings.scopes].toSorted(),
				publicKey.toString('base64'),
			]),
		)
		.digest('hex');
}

/** The form body for NetSuite's token endpoint. */
export function buildTokenRequestBody(clientAssertion: string): string {
	return new URLSearchParams({
		grant_type: 'client_credentials',
		client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
		client_assertion: clientAssertion,
	}).toString();
}

function base64url(text: string): string {
	return Buffer.from(text).toString('base64url');
}

/**
 * Parses the PEM, repairing line breaks that n8n's single-line password input
 * flattens to spaces or that arrive escaped as `\n`. Errors never echo the key.
 */
function readPrivateKey(pem: string): KeyObject {
	// Only a private-key block: a bundle may start with EC PARAMETERS or a certificate.
	const match = /-----BEGIN ((?:[A-Z]+ )*PRIVATE KEY)-----([\s\S]*?)-----END \1-----/.exec(
		pem.replaceAll('\\n', '\n'),
	);
	if (!match) {
		throw new Error(`${LABEL}: the private key is not a PEM block (-----BEGIN PRIVATE KEY----- ...)`);
	}
	const [, label, body] = match;
	const lines = body!.replace(/\s+/g, '').match(/.{1,64}/g) ?? [];
	try {
		return createPrivateKey(`-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`);
	} catch {
		throw new Error(`${LABEL}: the private key could not be read. Paste the whole PEM private key.`);
	}
}

function assertKeyFitsAlgorithm(key: KeyObject, algorithm: M2mAlgorithm): void {
	if (algorithm === 'ES256') {
		if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
			throw new Error(`${LABEL}: ES256 needs an EC P-256 (prime256v1) private key`);
		}
		return;
	}
	if (key.asymmetricKeyType !== 'rsa' && key.asymmetricKeyType !== 'rsa-pss') {
		throw new Error(`${LABEL}: PS256 needs an RSA private key`);
	}
}
