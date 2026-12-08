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

Oracle is phasing out TBA: starting with NetSuite 2027.1, new integrations can't use TBA for REST web services, SOAP web services or RESTlets, and existing integrations keep working until end of support. Plan new integrations on OAuth 2.0. See [Preparing for Token-based Authentication (TBA) End of Support](https://docs.oracle.com/en/cloud/saas/netsuite/ns-online-help/section_0525020842.html).

### Usage

Use the stock **HTTP Request** node:

1. **Authentication**: Predefined Credential Type → **NetSuite TBA API**.
2. **URL**: `https://<account-id>.suitetalk.api.netsuite.com/services/rest/...`, with the account ID in lower case and `-` instead of `_` (e.g. `1234567-sb1`).
3. For SuiteQL, `POST /services/rest/query/v1/suiteql` with header `Prefer: transient` and body `{"q": "SELECT ..."}`.

The signature covers the method, the URL, its query string and the node's query parameters.

The credential only signs HTTPS requests to the account's own hosts, `<account-id>.suitetalk.api.netsuite.com` (REST web services) and `<account-id>.restlets.api.netsuite.com` (RESTlets). It refuses any other destination, because the header carries the consumer key and token ID.

The **Test** button runs `SELECT 1 AS ok FROM DUAL` through SuiteQL, so the token's role needs REST web services and SuiteQL access for the test to pass.

### Limitations

- Query parameter values must be plain strings, numbers, booleans or null (sent as an empty value). Arrays and objects are rejected instead of being signed wrongly.
- Query parameters starting with `oauth_` are rejected: they belong in the OAuth header.
- Form-encoded (`application/x-www-form-urlencoded`) body parameters are not signed. NetSuite REST uses JSON bodies.

## Development

```sh
pnpm install
pnpm test        # Vitest; signatures are checked against the independent oauth-1.0a library
pnpm lint        # oxlint --type-aware
pnpm checkTypes  # TypeScript 7
pnpm build       # CommonJS into dist/
```

## Credits

Signing approach informed by the MIT-licensed NetSuite community nodes from [drudge](https://github.com/drudge/n8n-nodes-netsuite) and its forks (ianpogi5, drowl87, cevahirkaragoez).

## License

MIT
