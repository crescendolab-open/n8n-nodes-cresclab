import type {
	ICredentialDataDecryptedObject,
	ICredentialTestRequest,
	ICredentialType,
	IHttpRequestOptions,
	INodeProperties,
} from 'n8n-workflow';

import { buildAuthorizationHeader, resolveRequestUrl } from '../netsuite/oauth1';
import { assertNetSuiteDestination, keepCredentialsOnOrigin, withAuthorization } from '../netsuite/url';

/**
 * NetSuite Token-Based Authentication (OAuth 1.0a, HMAC-SHA256).
 *
 * Signs every request in `authenticate`, so the stock HTTP Request node can call
 * NetSuite through "Predefined Credential Type" without any Code-node signing.
 */
export class NetSuiteTbaApi implements ICredentialType {
	name = 'netSuiteTbaApi';

	displayName = 'NetSuite TBA API';

	documentationUrl = 'https://github.com/crescendolab-open/n8n-nodes-cresclab#netsuite-tba-api';

	httpRequestNode = {
		name: 'NetSuite',
		docsUrl: 'https://github.com/crescendolab-open/n8n-nodes-cresclab#netsuite-tba-api',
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
			displayName: 'Consumer Key',
			name: 'consumerKey',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
		},
		{
			displayName: 'Consumer Secret',
			name: 'consumerSecret',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
		},
		{
			displayName: 'Token ID',
			name: 'tokenId',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
		},
		{
			displayName: 'Token Secret',
			name: 'tokenSecret',
			type: 'string',
			typeOptions: { password: true },
			default: '',
			required: true,
		},
	];

	// An own property, not a class method: with a prototype method, n8n 2.49.8 left
	// `authenticate` out of the editor's credential metadata (observed in
	// /types/credentials.json), which hides the credential from HTTP Request's
	// `has:authenticate` picker.
	authenticate = async (
		credentials: ICredentialDataDecryptedObject,
		requestOptions: IHttpRequestOptions,
	): Promise<IHttpRequestOptions> => {
		const tba = {
			accountId: requireString(credentials, 'accountId'),
			consumerKey: requireString(credentials, 'consumerKey'),
			consumerSecret: requireString(credentials, 'consumerSecret'),
			tokenId: requireString(credentials, 'tokenId'),
			tokenSecret: requireString(credentials, 'tokenSecret'),
		};
		const url = resolveRequestUrl(requestOptions);
		assertNetSuiteDestination(url, tba.accountId, 'NetSuite TBA');
		const authorization = buildAuthorizationHeader({
			method: requestOptions.method ?? 'GET',
			url,
			credentials: tba,
		});
		keepCredentialsOnOrigin(requestOptions);
		requestOptions.headers = withAuthorization(requestOptions.headers, authorization);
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

function requireString(credentials: ICredentialDataDecryptedObject, key: string): string {
	const value = credentials[key];
	if (typeof value !== 'string' || value.trim() === '') {
		throw new Error(`NetSuite TBA credential: "${key}" is empty`);
	}
	return value.trim();
}
