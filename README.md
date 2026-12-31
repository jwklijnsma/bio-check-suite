# BIO Check Suite

Checks code, clusters and RHEL 10 hosts against a practical baseline inspired by the **Baseline
Informatiebeveiliging Overheid (BIO2)**, and writes a `plan.md` with the steps to fix what it finds.

![The plan in the web GUI](docs/assets/plan.png)

| | Checks |
|---|---|
| **Code scanner** | Secrets, cryptography, injection, Ansible, Helm, OpenShift manifests, Dockerfiles, Compose, GitHub and GitLab CI |
| **Cluster** | OpenShift and Kubernetes: cluster-admin, privileged pods, network policies, TLS, audit log, encryption, SCCs, Pod Security |
| **RHEL 10 host** | SSH, firewall, SELinux, auditd, updates, accounts |

> [!IMPORTANT]
> These are heuristic checks, not a compliance attestation. The control numbers follow ISO/IEC 27002:2022,
> which part 2 of BIO2 uses as well. Compare findings with the official documents on
> [bio-overheid.nl](https://www.bio-overheid.nl/).

## Run it in a cluster

```bash
helm upgrade --install bio oci://ghcr.io/jwklijnsma/charts/bio-check-suite -n bio --create-namespace
kubectl port-forward -n bio svc/bio-bio-check-suite 8080:80
kubectl exec -n bio deploy/bio-bio-check-suite -- cat /data/web-token      # to log in
```

It scans the cluster right away and then every 24 hours, with read-only rights. Ingress, Route, single sign-on
and private repositories: [Run in a cluster](docs/kubernetes.md).

## Scan code

```bash
pip install git+https://github.com/jwklijnsma/bio-check-suite
bio-suite scan .                     # writes plan.md, exit code 1 from severity high
bio-suite serve --no-token           # the web GUI on http://127.0.0.1:8080
```

```bash
docker run --rm -v "$PWD:/work" -w /work --user "$(id -u):0" ghcr.io/jwklijnsma/bio-check-suite scan . -o plan.md
```

All rules: [Code scanner](docs/code-scanner.md). What the plan looks like: [The plan](docs/plan.md).

---

# The standalone scripts

Each script is one file that also works without the suite. The first two need only Python 3; copy the one you need.

| Script | Runs on |
|---|---|
| `rhel10_bio_check.py` | A RHEL 10 host, directly |
| `openshift_bio_check.py` | Anywhere with `oc`/`kubectl` logged into a cluster |
| `bio_pipeline_check.py` | A CI pipeline; needs PyYAML |

## 1. `rhel10_bio_check.py` — RHEL 10 host

### Usage

```bash
# Copy to the target host
scp rhel10_bio_check.py user@host:/tmp/

# Run directly on the host (sudo recommended for full accuracy —
# reading /etc/shadow and full audit rules needs root)
ssh user@host 'sudo python3 /tmp/rhel10_bio_check.py'

# HTML report for an auditor
ssh user@host 'sudo python3 /tmp/rhel10_bio_check.py --format html -o /tmp/bio-report.html'
scp user@host:/tmp/bio-report.html .
```

No pip install required — pure standard library.

### What it checks

| ID | Severity | Area | Description |
|---|---|---|---|
| `RHL001` | Medium/High | SSH | `PermitRootLogin` not disabled |
| `RHL002` | Low/Medium | SSH | `PasswordAuthentication` not disabled |
| `RHL003` | Critical | SSH | `PermitEmptyPasswords yes` |
| `RHL004` | Low | SSH | `X11Forwarding yes` |
| `RHL005` | Medium | SSH | `MaxAuthTries` unset or > 4 |
| `RHL006` | Low | SSH | `ClientAliveInterval` unset/0 |
| `RHL010` | Medium/High | Firewall | firewalld/nftables inactive or not enabled at boot |
| `RHL011` | Medium | Firewall | Default firewalld zone is `trusted` |
| `RHL020` | High/Critical | SELinux | Not in `Enforcing` mode |
| `RHL021` | High | SELinux | `/etc/selinux/config` won't be Enforcing after reboot |
| `RHL030` | High | Auditd | `auditd` not active |
| `RHL031` | Medium | Auditd | `auditd` active but not enabled at boot |
| `RHL032` | Low | Auditd | No audit rules configured |
| `RHL040` | High | Updates | Pending security updates (via `dnf updateinfo`) |
| `RHL041` | Low | Updates | `dnf-automatic.timer` not active/enabled |
| `RHL050` | Medium | Accounts | Password minimum length (`pwquality minlen`) < 14 or unset |
| `RHL051` | Medium | Accounts | `PASS_MAX_DAYS` > 90 or unset |
| `RHL052` | Medium | Accounts | `pam_faillock` not configured (no lockout policy) |
| `RHL053` | Critical | Accounts | Extra account(s) with UID 0 besides root |
| `RHL054` | Critical | Accounts | Account(s) with an empty password hash |

---

## 2. `openshift_bio_check.py` — live OpenShift cluster

### Usage

```bash
oc login https://api.cluster.example.com:6443

python3 openshift_bio_check.py
python3 openshift_bio_check.py --format html -o bio-report.html
python3 openshift_bio_check.py --format json -o bio-report.json --fail-on critical
```

Uses whatever `oc` (preferred) or `kubectl` context is currently active — it
does not manage login/auth itself. Cluster-scoped resources (`ClusterRoleBinding`,
`SecurityContextConstraints`, `apiserver`) typically need `cluster-reader` or
better to read.

### What it checks

| ID | Severity | Area | Description |
|---|---|---|---|
| `OCPL001` | Critical | Toegangsbeveiliging | `kubeadmin` bootstrap credential still present |
| `OCPL002` | High | Toegangsbeveiliging | `cluster-admin` granted to a non-default subject |
| `OCPL003` | High | Logging en monitoring | API server audit profile is `None`/unset |
| `OCPL004` | High | Cryptografie | etcd/API encryption type is `identity`/unset (not `aescbc`/`aesgcm`) |
| `OCPL005` | Medium | Hardening | Custom SCC allows `allowPrivilegedContainer: true` |
| `OCPL006` | Medium | Netwerkbeveiliging | Namespace(s) with no `NetworkPolicy` |
| `OCPL007` | Medium/High | Cryptografie / Transportbeveiliging | `Route` missing TLS or allows insecure edge termination |
| `OCPL008` | Critical | Hardening | Running pod(s) with `privileged: true` outside system namespaces |
| `OCPL009` | High | Netwerkbeveiliging | Running pod(s) with `hostNetwork: true` outside system namespaces |

System namespaces (`openshift-*`, `kube-*`, `default`) are excluded from the
namespace/workload checks since cluster components legitimately need elevated
access there.

---

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings at/above `--fail-on` severity |
| `1` | Findings at/above `--fail-on` severity |
| `2` | Usage/runtime error (e.g. `oc`/`kubectl` not found or not logged in) |

## CLI options (both scripts)

| Flag | Description |
|---|---|
| `--format {text,json,html}` | Output format (default: `text`) |
| `-o, --output FILE` | Write report to a file instead of stdout |
| `--fail-on {low,medium,high,critical}` | Minimum severity that triggers exit code 1 (default: `high`) |

`openshift_bio_check.py` additionally accepts `--binary` to point at a
specific `oc`/`kubectl` path.

## Testing

```bash
pip install -e ".[dev]"
python -m pytest -q
```

Tests mock `subprocess`/the cluster client so they run without a real RHEL
host or OpenShift cluster.

## Limitations

- **Code scanner**: patterns on single lines, no data-flow analysis; see [Limitations](docs/limitations.md).
- **RHEL script**: without root, `/etc/shadow` and some audit-rule checks
  degrade to an `INFO` finding rather than a hard pass/fail — always run with
  `sudo` for a complete scan.
- **OpenShift script**: read access to cluster-scoped resources is required
  for full coverage; missing permissions degrade individual checks to `INFO`
  rather than failing the whole run.
- Both are a practical/core hardening subset, not an exhaustive OpenSCAP-style
  or full-BIO2 audit.
- Control-category labels are illustrative, not authoritative BIO2 clause
  numbers.
