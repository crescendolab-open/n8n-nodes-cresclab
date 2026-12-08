import type { IDataObject, IHttpRequestOptions } from 'n8n-workflow';

/**
 * The request shapes n8n hands to a credential's `authenticate` function:
 * the HTTP Request node still passes legacy options (`uri`), while credential
 * tests and node helpers pass `IHttpRequestOptions` (`baseURL` + `url`).
 */
export interface SignableRequest {
	uri?: string;
	url?: string;
	baseURL?: string;
	qs?: Record<string, unknown>;
}

/** `1234567_SB1` → `1234567-sb1.suitetalk.api.netsuite.com`, the account's REST host. */
export function netsuiteRestHost(accountId: string): string {
	return `${netsuiteHostPrefix(accountId)}.suitetalk.api.netsuite.com`;
}

function netsuiteHostPrefix(accountId: string): string {
	return accountId.trim().toLowerCase().replaceAll('_', '-');
}

/**
 * Refuses a request bound anywhere but the account's own REST web services
 * or RESTlet host over HTTPS: its Authorization header carries credentials.
 */
export function assertNetSuiteDestination(url: URL, accountId: string, label: string): void {
	const prefix = netsuiteHostPrefix(accountId);
	const allowed = [
		`https://${prefix}.suitetalk.api.netsuite.com`,
		`https://${prefix}.restlets.api.netsuite.com`,
	];
	// `origin` includes the scheme and any non-default port, so both must match too.
	// A blob: URL can carry an https origin, so check the scheme itself as well.
	if (url.protocol !== 'https:' || !allowed.includes(url.origin)) {
		throw new Error(
			`${label}: refusing to authenticate a request to ${url.origin}. Use ${allowed[0]} or ${allowed[1]}.`,
		);
	}
}

/**
 * The URL n8n's transport will send to, without `qs`: it sends to `url` when
 * both `url` and `uri` are set, resolved against `baseURL` like axios does.
 */
export function resolveTargetUrl(request: SignableRequest, label: string): URL {
	// Authenticate nothing the transport could send elsewhere.
	if (request.uri && request.url !== undefined && request.uri !== request.url) {
		throw new Error(`${label}: the request has both uri and url, and they differ`);
	}
	const target = request.url ?? request.uri;
	if (target?.startsWith('//')) {
		throw new Error(
			`${label}: refusing to authenticate the network-path reference "${target}". Use an absolute https URL.`,
		);
	}
	const href = joinUrl(request.baseURL, target);
	if (!href) throw new Error(`${label}: the request has no URL to authenticate`);
	return new URL(href);
}

/** Joins like axios does: an absolute URL wins, otherwise the path goes after the base. */
function joinUrl(baseURL: string | undefined, url: string | undefined): string | undefined {
	if (!url) return baseURL;
	if (!baseURL || /^[a-z][a-z\d+\-.]*:\/\//i.test(url)) return url;
	return baseURL.replace(/\/+$/, '') + '/' + url.replace(/^\/+/, '');
}

/** Copies the headers without any `authorization` header, whatever its case, then sets ours. */
export function withAuthorization(headers: IDataObject | undefined, authorization: string): IDataObject {
	const kept = Object.entries(headers ?? {}).filter(([key]) => key.toLowerCase() !== 'authorization');
	return { ...Object.fromEntries(kept), Authorization: authorization };
}

/**
 * HTTP Request nodes below version 4.4 forward credentials when a redirect leaves the
 * origin. The header must never follow a redirect away from the checked NetSuite host.
 */
export function keepCredentialsOnOrigin(requestOptions: IHttpRequestOptions): void {
	requestOptions.sendCredentialsOnCrossOriginRedirect = false;
}

/** Refuses requests that skip TLS certificate checks, in both request shapes n8n passes. */
export function assertCertificateChecked(requestOptions: IHttpRequestOptions, label: string): void {
	const legacy = requestOptions as IHttpRequestOptions & { rejectUnauthorized?: boolean };
	const skip = requestOptions.skipSslCertificateValidation as unknown;
	if (
		legacy.rejectUnauthorized === false ||
		requestOptions.agentOptions?.rejectUnauthorized === false ||
		skip === true ||
		skip === 'true'
	) {
		throw new Error(
			`${label}: refusing to send the token with TLS certificate checks turned off. Turn off "Ignore SSL Issues".`,
		);
	}
}
