# Connect an AI agent (MCP)

Trivy UI can serve its reports to AI agents such as Claude Code over the
[Model Context Protocol](https://modelcontextprotocol.io). The endpoint is
`https://<host>/api/mcp`. It is read-only and disabled by default.

An agent can then answer questions such as "Which critical vulnerabilities in
`team-a` have a fix?"

## Choose how agents sign in

| `auth.mode` | Sign in through the identity provider | Static token |
|---|---|---|
| `oidc` | Yes | Optional |
| `local` | No | Required |
| `none` | The endpoint is open, like the dashboard | Not available |

Both ways use the [access policy](02-authentication-and-access-control.md#access-policy).
An agent sees exactly what the policy grants to its person or token.

### Sign in through the identity provider

People sign in with their own account, and their user and group rules apply.

```yaml
mcp:
  enabled: true
auth:
  mode: oidc   # with the settings of single sign-on
```

The identity provider must:

1. Let the MCP client register or be registered as a public client with PKCE,
   with the scopes in `auth.oidc.scopes`. To let clients request others, set
   `mcp.oidcScopes`.
2. Issue access tokens as JWT whose audience (`aud`) is
   `https://<host>/api/mcp`. If your provider uses another audience, set it in
   `mcp.oidcAudience`. It cannot be the client ID of the dashboard.
3. Put the user name and groups into the access token, or return them from the
   user info endpoint for that token. The claims are those of single sign-on.
   Without the groups, no `group:` rule applies, not even one that denies.

Groups are read again after five minutes at most.

Add the server and sign in:

```bash
claude mcp add --transport http trivy-ui https://trivy.example.com/api/mcp
```

Then run `/mcp` in Claude Code and choose `trivy-ui`.

### Static token

Use a token for clients that cannot open a browser, such as a scheduled job.

1. Generate a token. Give the token to the client and keep the hash:

   ```bash
   docker run --rm locustbaby/trivy-ui generate-token
   ```

2. Put the hash into a Secret, under a name of your choice:

   ```yaml
   # tokens.yaml
   tokens:
     nightly-agent: <hash>
   ```

   ```bash
   kubectl create secret generic trivy-ui-mcp --from-file=tokens.yaml
   ```

3. Grant the token access and enable the endpoint:

   ```yaml
   mcp:
     enabled: true
     tokens:
       existingSecret: trivy-ui-mcp
   auth:
     policy: |
       p, role:viewer, *, *, *, allow
       g, token:nightly-agent, role:viewer
   ```

4. Connect:

   ```bash
   claude mcp add --transport http trivy-ui https://trivy.example.com/api/mcp \
     --header "Authorization: Bearer $TRIVY_UI_TOKEN"
   ```

A token does not expire. To revoke it, remove its line and restart Trivy UI.
Tokens work on the MCP endpoint only, not on the REST API.

## Tools

| Tool | Returns |
|---|---|
| `list_clusters` | Clusters with their namespaces and report types |
| `get_overview` | Findings by severity and type, and the workloads with the most critical ones |
| `list_vulnerabilities` | Every vulnerability once, or those of one package or image |
| `list_packages` | The packages to upgrade, everywhere or in one image |
| `list_images` | The images to rebuild for a vulnerability or a package, with the workloads that run them |
| `list_reports` | Reports with their finding counts, by type, cluster, namespace or name |
| `get_report` | The findings of one report, by severity or only those with a fix |

Each call is logged as `mcp_tool_called` with the user or token name.

## Troubleshooting

| Answer | Reason |
|---|---|
| `404` | `mcp.enabled` is `false` |
| `401` | The token is unknown, expired or meant for another audience. The log entry `mcp_auth_failed` says which |
| `403` | The token is valid, but the policy grants it nothing |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `MCP_ENABLED` | `false` | Serves the endpoint |
| `MCP_OIDC_AUDIENCE` | the public URL of the endpoint | Audience that access tokens must have |
| `MCP_OIDC_SCOPES` | `AUTH_OIDC_SCOPES` | Scopes that clients request, separated by spaces |
| `MCP_TOKENS_PATH` | *(empty)* | File with the names and hashes of static tokens |
