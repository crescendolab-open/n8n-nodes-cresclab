# @crescendolab/n8n-nodes-cresclab

[n8n](https://n8n.io/) credentials maintained by Crescendo Lab. The package ships credentials only, no nodes: you use them with n8n's stock **HTTP Request** node.

## Installation

Settings → Community Nodes refuses packages without nodes, so install this one on a self-hosted n8n with npm instead:

- **Docker or a VM**: run `npm install @crescendolab/n8n-nodes-cresclab` in `~/.n8n/nodes` (the n8n user's home), then restart n8n.
- **Helm ([community-charts/n8n](https://github.com/community-charts/helm-charts/tree/main/charts/n8n))**: add the package to `nodes.external.packages`. In queue mode it is installed on the main and worker pods.

n8n v3 stops loading installed community packages that n8n has not verified unless `N8N_UNVERIFIED_PACKAGES_ENABLED=true`. This package cannot be verified without a node, so set that variable before you upgrade to v3.

## NetSuite TBA API

A credential for NetSuite Token-Based Authentication (TBA: OAuth 1.0a, HMAC-SHA256).

n8n's built-in credentials can't do this: Custom Auth only sends fixed values, and the OAuth1 API credential expects a three-legged authorization flow and has no `realm` field. NetSuite needs a fresh signature on every request, so this credential signs each request in its `authenticate` function.

### Fields

| Field | Example |
| --- | --- |
| Account ID | `1234567` or `1234567_SB1` (sandbox) |
| Consumer Key / Consumer Secret | From the NetSuite integration record |
| Token ID / Token Secret | From the NetSuite access token |

Oracle is phasing out TBA: starting with NetSuite 2027.1, new integrations can't use TBA for REST web services, SOAP web services or RESTlets, and existing integrations keep working until end of support. Plan new integrations on OAuth 2.0, for example with [NetSuite OAuth2 M2M API](#netsuite-oauth2-m2m-api). See [Preparing for Token-based Authentication (TBA) End of Support](https://docs.oracle.com/en/cloud/saas/netsuite/ns-online-help/section_0525020842.html).

### Usage

Use the stock **HTTP Request** node:

1. **Authentication**: Predefined Credential Type → **NetSuite TBA API**.
2. **URL**: `https://<account-id>.suitetalk.api.netsuite.com/services/rest/...`, with the account ID in lower case and `-` instead of `_` (e.g. `1234567-sb1`).
3. For SuiteQL, `POST /services/rest/query/v1/suiteql` with header `Prefer: transient` and body `{"q": "SELECT ..."}`.

The signature covers the method, the URL, its query string and the node's query parameters.

The credential only signs HTTPS requests to the account's own hosts, `<account-id>.suitetalk.api.netsuite.com` (REST web services) and `<account-id>.restlets.api.netsuite.com` (RESTlets). It refuses any other destination and never lets the header follow a redirect to another origin, because the header carries the consumer key and token ID.

The **Test** button runs `SELECT 1 AS ok FROM DUAL` through SuiteQL, so the token's role needs REST web services and SuiteQL access for the test to pass.

### Limitations

- Query parameter values must be plain strings, numbers, booleans or null (sent as an empty value). Arrays and objects are rejected instead of being signed wrongly.
- Query parameters starting with `oauth_` are rejected: they belong in the OAuth header.
- Form-encoded (`application/x-www-form-urlencoded`) body parameters are not signed. NetSuite REST uses JSON bodies.

## NetSuite OAuth2 M2M API

A credential for the NetSuite OAuth 2.0 client credentials grant (machine to machine), for unattended workflows. No one has to sign in and no refresh token expires: the credential signs a short-lived JWT with your certificate's private key and trades it for a 60-minute access token.

n8n's built-in OAuth2 API credential can't do this: its client credentials grant sends a client secret, while NetSuite expects a JWT client assertion signed with a certificate.

### NetSuite setup

1. Enable the OAuth 2.0 feature (Setup → Company → Enable Features → SuiteCloud → Manage Authentication).
2. Create an integration record with **Client Credentials (Machine to Machine) Grant** and the scopes you need (REST Web Services, RESTlets). Note the **Client ID**.
3. Create a key pair and a certificate. For ES256 (EC P-256):

   ```sh
   umask 077
   openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 730 \
     -keyout private.pem -out public.pem -subj "/CN=n8n-netsuite-m2m"
   ```

   NetSuite accepts certificates valid for up to two years. For PS256, use an RSA key of 3072 or 4096 bits.
4. In Setup → Integration → Manage Authentication → OAuth 2.0 Client Credentials (M2M) Setup, map the integration record to an entity and role and upload `public.pem`. Note the **Certificate ID**.

### Fields

| Field | Value |
| --- | --- |
| Account ID | `1234567` or `1234567_SB1` (sandbox) |
| Client ID | From the integration record |
| Certificate ID | From the M2M setup page |
| Private Key | The contents of `private.pem`. Line breaks flattened by pasting are fine |
| Algorithm | ES256 for an EC P-256 key, PS256 for an RSA key |
| Scopes | Must be allowed by the integration record |

### Usage

Use the stock **HTTP Request** node with Predefined Credential Type → **NetSuite OAuth2 M2M API**, with the same URLs as for the TBA credential.

- The token request goes to `https://<account-id>.suitetalk.api.netsuite.com/services/rest/auth/oauth2/v1/token`. The JWT has `iss` = client ID, `kid` = certificate ID, `aud` = the token URL, `scope` = the chosen scopes, and lives 5 minutes.
- Like the TBA credential, it sends the token only over HTTPS to `<account-id>.suitetalk.api.netsuite.com` and `<account-id>.restlets.api.netsuite.com`, never lets it follow a redirect to another origin, and refuses requests with **Ignore SSL Issues** turned on.
- The **Test** button runs `SELECT 1 AS ok FROM DUAL`, so it needs the REST Web Services scope and a role with SuiteQL access. A RESTlets-only credential can work and still fail the test.
- The certificate expires (at most two years). Upload a new one and update the Certificate ID and Private Key before then.

### Token caching and retries

n8n stores the access token in the credential, hidden and redacted, together with its expiry and a fingerprint of the account, client ID, certificate ID, public key, algorithm and scopes.

- A cached token is used only while it has more than two minutes left and the fingerprint matches. Otherwise the credential asks n8n for a new token before anything is sent, so rotating the key or changing scopes takes effect on the next request.
- n8n's authentication retry sends each request at most once, whatever its method: after a timeout or an error response, the stock HTTP Request node would otherwise fetch a new token and replay the request, which could repeat a NetSuite write (RESTlet GET handlers can write too). SuiteQL queries (`/services/rest/query/v1/suiteql`) are the exception, because they only read. The node's own **Retry On Fail** setting is separate and still resends; leave it off for writes.
- The flip side: if NetSuite stops accepting a token before it expires (for example, the M2M mapping was revoked), requests fail with 401 until the token's hour is up. To get a new token sooner, recreate the credential.
- With the HTTP Request node's **Never Error** response option, a 401 comes back as data and fetches no new token. Tokens are still renewed before they expire.

## Development

```sh
pnpm install
pnpm test        # Vitest; signatures are checked against the independent oauth-1.0a and jose libraries
pnpm lint        # oxlint --type-aware
pnpm checkTypes  # TypeScript 7
pnpm build       # CommonJS into dist/
```

## Credits

Signing approach informed by the MIT-licensed NetSuite community nodes from [drudge](https://github.com/drudge/n8n-nodes-netsuite) and its forks (ianpogi5, drowl87, cevahirkaragoez).

## License

MIT
