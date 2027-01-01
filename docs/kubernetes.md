# Run in a cluster

```bash
helm upgrade --install bio oci://ghcr.io/jwklijnsma/charts/bio-check-suite \
  -n bio --create-namespace
kubectl port-forward -n bio svc/bio-bio-check-suite 8080:80
kubectl exec -n bio deploy/bio-bio-check-suite -- cat /data/web-token
```

Open <http://localhost:8080> and log in with that token. The first cluster scan has already started.

=== "OpenShift"

    ```yaml
    route:
      enabled: true
    ```

    Runs under `restricted-v2`. The chart sees by itself that the cluster has Routes. If you render
    without a cluster, set `openshift: true`.

=== "Kubernetes"

    ```yaml
    ingress:
      enabled: true
      className: nginx
      host: bio.example.com
      tlsSecret: bio-tls
      annotations:
        cert-manager.io/cluster-issuer: letsencrypt
    ```

    Works in a namespace that enforces the `restricted` Pod Security level.

## What it may read

The service account can only read, and only this:

| Resource | Why |
|---|---|
| Namespaces, pods | Privileged pods, host network, Pod Security levels |
| ClusterRoleBindings | Who is cluster-admin |
| NetworkPolicies, Ingresses, Routes | Isolation and TLS |
| SCCs, `apiserver/cluster` (OpenShift) | Privileged SCCs, audit log, etcd encryption |
| Metadata of `secret/kubeadmin` (OpenShift) | Whether the account still exists |

!!! note
    Kubernetes has no separate right for metadata, so the role allows `get` on that one secret. The
    app asks for the metadata only.

Only want the code scanner? Set `clusterScan.enabled: false`; then no cluster roles are made.

## Single sign-on

Any OpenID Connect provider works, such as Keycloak. Register `https://bio.example.com/auth/callback`
as redirect URI and put the client secret in a Secret with the key `client-secret`.

```yaml
auth:
  oidc:
    issuer: https://keycloak.example.com/realms/example
    clientId: bio-check-suite
    existingSecret: bio-oidc
    publicUrl: https://bio.example.com
    allowedGroups: security,platform
```

With single sign-on the access token only works for scripts.

## Private repositories

```yaml
git:
  allowedHosts: github.com,git.example.com
  tokenHost: git.example.com
  existingSecret: bio-git        # key: token, read-only access is enough
```

The app runs inside your network, so it only clones from the hosts in `allowedHosts`.

## Settings

The chart sets these; use them directly when you run the container yourself.

| Variable | Meaning |
|---|---|
| `BIO_WEB_TOKEN` | Access token, 16 characters or more. Empty: made once, in `/data/web-token` |
| `BIO_API_ALLOWED_IPS` | Networks that may use the token |
| `BIO_TRUST_PROXY` | `1`: take the client address from `X-Forwarded-For` |
| `BIO_CLUSTER_SCAN_HOURS` | Scan the cluster every so many hours, `0` for never |
| `BIO_CLUSTER_NAME` | Name in reports |
| `BIO_GIT_ALLOWED_HOSTS` | Default `github.com,gitlab.com`; `*` allows any host |
| `BIO_GIT_TOKEN`, `BIO_GIT_TOKEN_HOST` | Token for private repositories, and the only host it is sent to |
| `BIO_OLLAMA_HOST`, `BIO_OLLAMA_MODEL`, `BIO_OLLAMA_API_KEY` | Optional suggestions |
| `BIO_OIDC_ISSUER`, `BIO_OIDC_CLIENT_ID`, `BIO_OIDC_CLIENT_SECRET`, `BIO_OIDC_ALLOWED_GROUPS`, `BIO_PUBLIC_URL` | Single sign-on |
| `BIO_MAX_UPLOAD_MB` | Default 50 |
