# Authentication and access control

Two questions, set up separately:

1. **Who is this?** The sign-in mode finds the user name and the groups.
2. **What may they see?** The access rules turn that name and those groups into
   clusters, namespaces and report types.

| `auth.mode` | Users | Groups come from | Access rules |
|---|---|---|---|
| `none` (default) | No sign-in | – | None: whoever reaches the page sees every report |
| `local` | Listed in `auth.yaml` with a password | `groups` of the user in `auth.yaml` | `scopes` in `auth.yaml`, the access policy, or both |
| `oidc` | Your identity provider | A claim that the provider sends | The access policy (required) |

One mode is active at a time. Which to use:

- **A few people, no identity provider**: `local`, with `scopes`.
- **A company account for everyone**: `oidc`, with a policy.
- **A login in front of Trivy UI**, such as oauth2-proxy: `none`. Trivy UI then
  does not know who the user is, so everyone sees the same.

Without a rule that allows it, a signed-in user sees nothing.

## Access policy

The policy is a list of rules in CSV, in the chart value `auth.policy`:

```csv
# p, who, cluster, namespace, report type, allow|deny
p, role:team-a, prod, team-a, *, allow

# g, who, role
g, group:team-a, role:team-a
```

A `p` line says what somebody may see. A `g` line gives a role to somebody.
Write the permissions once for a role, then give the role to groups.

| Column | Values |
|---|---|
| who | `group:<name>`, `user:<name>`, `role:<name>`, `token:<name>` for a [static MCP token](07-mcp.md), or `*` for every signed-in user and token |
| cluster | A cluster name as the page shows it, or `*` |
| namespace | A namespace, `*` for all namespaces, or `_` for reports without a namespace |
| report type | A type from the table below, or `*` |

- **`*` does not include `_`.** Nodes, cluster roles and compliance have no
  namespace. Whoever needs everything gets two lines, one with `*` and one with `_`.
- **Names are exact.** `team-*` is refused. A team with three namespaces has three lines.
- **A `deny` always wins**, also over an `allow` from another group. To show
  something to a few people only, leave it out of the common role and allow it in
  theirs.
- **A rule that cannot be read stops the start**, for example a role without rules
  or `team-*`. The server logs the reason, and Kubernetes keeps the old pod. A
  misspelled name that looks valid is not noticed, so check the result.

| With a namespace | Without a namespace (`_`) |
|---|---|
| `vulnerabilityreports` | `clustervulnerabilityreports` |
| `configauditreports` | `clusterconfigauditreports` |
| `rbacassessmentreports` | `clusterrbacassessmentreports` |
| `infraassessmentreports` | `clusterinfraassessmentreports` |
| `sbomreports` | `clustersbomreports` |
| `exposedsecretreports` | `clustercompliancereports` |

### Examples

**Everyone sees everything.**

```csv
p, role:viewer, *, *, *, allow
p, role:viewer, *, _, *, allow
g, *, role:viewer
```

**Each team sees its own namespaces, the platform team sees everything.**

```csv
p, role:admin, *, *, *, allow
p, role:admin, *, _, *, allow
p, role:payments, prod, payments, *, allow
p, role:payments, prod, checkout, *, allow
p, role:payments, staging, *, *, allow
p, role:search, prod, search, *, allow

g, group:platform, role:admin
g, group:payments-developers, role:payments
g, group:search-developers, role:search
```

**Everyone sees everything except exposed secrets, which only security sees.**

```csv
p, role:viewer, *, *, vulnerabilityreports, allow
p, role:viewer, *, *, configauditreports, allow
p, role:viewer, *, *, rbacassessmentreports, allow
p, role:viewer, *, *, infraassessmentreports, allow
p, role:viewer, *, *, sbomreports, allow
p, role:viewer, *, _, *, allow
p, role:security, *, *, exposedsecretreports, allow

g, *, role:viewer
g, group:security, role:security
```

**An auditor sees compliance only, and one person sees one namespace.**

```csv
p, role:auditor, *, _, clustercompliancereports, allow
p, user:sam@example.com, prod, payments, vulnerabilityreports, allow
g, group:auditors, role:auditor
```

## Sign in with OIDC

Works with any OpenID Connect provider that supports discovery.

1. Register a web application at the provider with the redirect URL
   `https://<host>/api/v1/auth/oidc/callback`.
2. Create the Secret:

   ```bash
   kubectl create secret generic trivy-ui-oidc \
     --from-literal=client-secret="$CLIENT_SECRET" \
     --from-literal=session-secret="$(openssl rand -hex 32)"
   ```

3. Set the chart values:

   ```yaml
   auth:
     mode: oidc
     oidc:
       issuerURL: https://idp.example.com
       clientID: trivy-ui
       redirectURL: https://trivy.example.com/api/v1/auth/oidc/callback
     policy: |
       p, role:admin, *, *, *, allow
       p, role:admin, *, _, *, allow
       p, role:payments, prod, payments, *, allow
       g, group:platform, role:admin
       g, group:payments-developers, role:payments
   ```

### Where the groups come from

You manage membership at the identity provider. Trivy UI reads the groups from
one claim at sign-in, and each value `x` in it is `group:x` in the policy. Set the
claim to what your provider sends:

| Provider | `auth.oidc.groupsClaim` | Also needed |
|---|---|---|
| Most providers | `groups` (default) | Turn the claim on for the application. Some need the extra scope `groups` |
| Keycloak, realm roles | `realm_access.roles` | The mapper "realm roles" must add them to the ID token or user info |
| Clerk, user metadata | `public_metadata.roles` | The scope `public_metadata` |

A dot reads a nested claim. Set `auth.oidc.scopes` to the whole list, for example
`[openid, email, profile, groups]`. Some providers send IDs instead of names; then
the ID goes into the policy.

- To see which of your groups were recognised, choose your name in the page. Groups
  that the policy does not mention are not shown.
- A change of groups takes effect at the next sign-in, at the latest after
  `auth.session.duration` (12 hours). A change of the policy takes effect when the
  pod has restarted, which the chart does by itself.
- The user name is the `email` claim in lowercase; an address marked as unverified
  is refused. Use `auth.oidc.usernameClaim` for another claim.
- Someone to whom the policy grants nothing cannot sign in.

## Sign in with local users

1. Create a password hash for each user:

   ```bash
   docker run -it --rm locustbaby/trivy-ui:v0.0.6 hash-password
   ```

2. Write `auth.yaml`. `scopes` are the short form of the access rules: cluster and
   namespaces, always with every report type. `*` and `_` mean the same as in the
   policy. A user gets their own scopes plus those of their groups:

   ```yaml
   version: v1
   users:
     admin:
       passwordHash: "$2a$12$REPLACE_WITH_YOUR_BCRYPT_HASH"
       scopes:
         - cluster: "*"
           namespaces: ["*", _]
     alex:
       passwordHash: "$2a$12$REPLACE_WITH_YOUR_BCRYPT_HASH"
       groups: [payments-developers]
   groups:
     payments-developers:
       scopes:
         - cluster: prod
           namespaces: [payments, checkout]
   ```

3. Create the Secret and install:

   ```bash
   kubectl create secret generic trivy-ui-auth \
     --from-file=auth.yaml=auth.yaml \
     --from-literal=session-secret="$(openssl rand -hex 32)"

   helm upgrade --install trivy-ui oci://registry-1.docker.io/locustbaby/trivy-ui \
     --set auth.mode=local \
     --set auth.local.existingSecret=trivy-ui-auth
   ```

### Limit report types for local users

Scopes cannot name report types. Add `auth.policy` for that; both sources count
together. Here the group gets its rules from the policy only, so it is empty in
`auth.yaml`, but it must be listed there:

```yaml
groups:
  auditors: {}
```

```csv
p, role:auditor, *, _, clustercompliancereports, allow
g, group:auditors, role:auditor
```

### Run with Docker

```bash
docker run -d \
  --name trivy-ui \
  -v /path/to/kubeconfigs:/kubeconfigs \
  -v $(pwd)/auth.yaml:/etc/trivy-ui/auth/auth.yaml:ro \
  -e KUBECONFIG_DIR=/kubeconfigs \
  -e AUTH_MODE=local \
  -e AUTH_SESSION_SECRET="$(openssl rand -hex 32)" \
  -e AUTH_COOKIE_SECURE=false \
  -p 8080:8080 \
  locustbaby/trivy-ui:v0.0.6
```

> [!IMPORTANT]
> `AUTH_COOKIE_SECURE=false` is for plain HTTP, such as `http://localhost:8080`.
> Behind HTTPS leave it out.

## Check the result

Sign in as a member of each group. The page shows only the clusters, namespaces and
report types that the user may see, and the totals count only those. A request for
anything else is answered with `403`:

```bash
curl -c cookie.txt http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alex","password":"..."}'
curl -b cookie.txt http://localhost:8080/api/v1/auth/me
curl -b cookie.txt 'http://localhost:8080/api/v1/reports?cluster=prod&namespace=kube-system'
```

Trend history recorded before report types were stored is hidden from users who
may see only some types.

The rules limit what a person sees in the page. What Trivy UI itself can read is
decided by its Kubernetes permissions; see
[Multi-cluster collection](03-multi-cluster-collection.md).

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `AUTH_MODE` | `none` | `none` (disabled), `local` (users in `auth.yaml`) or `oidc` (single sign-on) |
| `AUTH_LOCAL_BACKEND` | `file` | Storage backend for local authentication (`file`) |
| `AUTH_FILE_PATH` | `/etc/trivy-ui/auth/auth.yaml` | Filesystem path to the `auth.yaml` configuration file |
| `AUTH_POLICY_PATH` | *(empty)* | Path to the access policy in CSV. Required for `oidc` |
| `AUTH_OIDC_ISSUER_URL` | *(empty)* | Issuer URL of the identity provider |
| `AUTH_OIDC_CLIENT_ID` | *(empty)* | Client ID |
| `AUTH_OIDC_CLIENT_SECRET` | *(empty)* | Client secret |
| `AUTH_OIDC_REDIRECT_URL` | *(empty)* | Absolute URL that ends with `/api/v1/auth/oidc/callback` |
| `AUTH_OIDC_SCOPES` | `openid email profile` | Requested scopes, separated by spaces |
| `AUTH_OIDC_USERNAME_CLAIM` | `email` | Claim that holds the user name |
| `AUTH_OIDC_GROUPS_CLAIM` | `groups` | Claim that holds the groups; `a.b` reads a nested claim |
| `AUTH_SESSION_SECRET` | *(empty)* | 32+ byte secret used to sign session cookies |
| `AUTH_SESSION_DURATION` | `12h` | Session validity duration (e.g. `12h`, `24h`, `7d`) |
| `AUTH_COOKIE_SECURE` | `true` | When `true`, session cookies require HTTPS. Set `false` for plain HTTP/localhost |
| `AUTH_COOKIE_SAME_SITE` | `lax` | Cookie SameSite policy: `lax`, `strict`, or `none` |
