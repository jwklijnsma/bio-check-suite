"""Checks of the live cluster, from inside a pod.

The checks are those of openshift_bio_check.py. That script calls `oc`; here `ApiClient` answers
the same questions through the Kubernetes API with the service account of the pod, so the
image needs no `oc` and no kubeconfig. Plain Kubernetes works too: checks for things that only
OpenShift has are skipped, and two for Kubernetes come instead.

Only reads. Of the kubeadmin secret the API is asked for metadata, never for its contents.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import requests

import openshift_bio_check as ocp

from .model import Finding, Result, from_script_finding

SA = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PATHS = {
    "secret": ("/api/v1", "secrets"), "namespaces": ("/api/v1", "namespaces"), "pods": ("/api/v1", "pods"),
    "clusterrolebindings": ("/apis/rbac.authorization.k8s.io/v1", "clusterrolebindings"),
    "networkpolicy": ("/apis/networking.k8s.io/v1", "networkpolicies"), "ingresses": ("/apis/networking.k8s.io/v1", "ingresses"),
    "apiserver": ("/apis/config.openshift.io/v1", "apiservers"), "routes": ("/apis/route.openshift.io/v1", "routes"),
    "scc": ("/apis/security.openshift.io/v1", "securitycontextconstraints"),
}
METADATA_ONLY = "application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1"


class ClusterError(RuntimeError):
    pass


def in_cluster() -> bool:
    return bool(os.environ.get("KUBERNETES_SERVICE_HOST")) and (SA / "token").is_file()


def available() -> bool:
    return in_cluster() or bool(shutil.which("oc") or shutil.which("kubectl"))


class ApiClient:
    """Stands in for openshift_bio_check.ClusterClient."""

    def __init__(self, base: str = "", token_file: Path = SA / "token", ca: str | bool = str(SA / "ca.crt")):
        if not base:
            host = os.environ["KUBERNETES_SERVICE_HOST"]
            base = f"https://{f'[{host}]' if ':' in host else host}:{os.environ.get('KUBERNETES_SERVICE_PORT', '443')}"
        self.base, self.token_file = base.rstrip("/"), token_file
        self.http = requests.Session()
        self.http.trust_env = False         # no proxy between a pod and its API server
        self.http.verify = ca

    def _get(self, path: str, params: dict | None = None, accept: str = "application/json", timeout: int = 60):
        # read the token each time: the kubelet renews it
        head = {"Authorization": f"Bearer {self.token_file.read_text().strip()}", "Accept": accept}
        return self.http.get(self.base + path, params=params, headers=head, timeout=timeout)

    def available(self) -> bool:
        return True

    def get_json(self, args: list[str], timeout: int = 60) -> tuple[bool, object, str]:
        """`["get", "routes", "--all-namespaces"]` and the like, as the script passes them to oc."""
        words = [a for a in args[1:] if not a.startswith("-")]
        ns = ""
        if "-n" in args:
            ns = args[args.index("-n") + 1]
            words.remove(ns)
        group, plural = PATHS[words[0]]
        path = f"{group}/namespaces/{ns}/{plural}" if ns else f"{group}/{plural}"
        try:
            if len(words) > 1:
                r = self._get(f"{path}/{words[1]}", accept=METADATA_ONLY if words[0] == "secret" else "application/json", timeout=timeout)
                return (True, r.json(), "") if r.ok else (False, None, self._error(r, f"{plural}/{words[1]}"))
            items: list = []
            params: dict = {"limit": 500}
            while True:
                r = self._get(path, params, timeout=timeout)
                if not r.ok:
                    return False, None, self._error(r, plural)
                data = r.json()
                items += data.get("items") or []
                token = (data.get("metadata") or {}).get("continue")
                if not token:
                    return True, {"items": items}, ""
                params["continue"] = token
        except (requests.RequestException, ValueError, OSError) as exc:
            return False, None, f"{plural}: {exc.__class__.__name__}"

    @staticmethod
    def _error(r, what: str) -> str:
        if r.status_code == 404:
            return f"{what} NotFound"
        if r.status_code in (401, 403):
            return f"{what}: no read access for the service account ({r.status_code})"
        return f"{what}: API server answered {r.status_code}"

    def groups(self) -> set[str]:
        r = self._get("/apis", timeout=15)
        r.raise_for_status()
        return {g["name"] for g in r.json().get("groups", [])}

    def version(self) -> str:
        try:
            return self._get("/version", timeout=15).json().get("gitVersion", "")
        except (requests.RequestException, ValueError, OSError):
            return ""


class CliClient(ocp.ClusterClient):
    """oc or kubectl with the current login, for use outside a cluster."""

    def groups(self) -> set[str]:
        import subprocess
        p = subprocess.run([self.binary, "api-versions"], capture_output=True, text=True, timeout=30, check=False)
        if p.returncode:
            raise ClusterError(f"{self.binary}: {p.stderr.strip()[:300] or 'not logged in'}")
        return {v.split("/")[0] for v in p.stdout.split() if "/" in v}

    def version(self) -> str:
        return ""


def _items(client, *args: str) -> tuple[list, str]:
    ok, data, err = client.get_json(["get", *args])
    return (data.get("items") or [], "") if ok else ([], err)


def _ingress_tls(client) -> list[Finding]:
    items, err = _items(client, "ingresses", "--all-namespaces")
    if err:
        return [Finding("K8SL001", "Cryptografie / Transportbeveiliging", "info", f"Ingresses could not be read: {err}", "ingress")]
    out = []
    for i in items:
        m = i.get("metadata", {})
        if not (i.get("spec") or {}).get("tls"):
            out.append(Finding("K8SL001", "Cryptografie / Transportbeveiliging", "high",
                               f"Ingress '{m.get('name')}' in namespace '{m.get('namespace')}' has no TLS.", f"ingress/{m.get('name')} ({m.get('namespace')})"))
    return out


def _pod_security(client) -> list[Finding]:
    items, err = _items(client, "namespaces")
    if err:
        return [Finding("K8SL002", "Hardening", "info", f"Namespaces could not be read: {err}", "namespace")]
    out = []
    for i in items:
        m = i.get("metadata", {})
        name = m.get("name", "")
        level = (m.get("labels") or {}).get("pod-security.kubernetes.io/enforce", "")
        if not ocp.is_system_namespace(name) and level not in ("baseline", "restricted"):
            out.append(Finding("K8SL002", "Hardening", "medium",
                               f"Namespace '{name}' {'enforces only privileged' if level else 'has no Pod Security level'}.", f"namespace/{name}"))
    return out


def scan(client=None, name: str = "") -> Result:
    if client is None:
        if in_cluster():
            client = ApiClient()
        elif available():
            client = CliClient()
        else:
            raise ClusterError("not running in a cluster, and no oc or kubectl found")
    try:
        groups = client.groups()
    except ClusterError:
        raise
    except (requests.RequestException, OSError, ValueError) as exc:
        # better no result than an empty one that looks clean
        raise ClusterError(f"the API server cannot be reached ({exc.__class__.__name__})") from exc
    openshift = not groups.isdisjoint({"route.openshift.io"})
    version = client.version()
    if openshift and version:
        version = f"(Kubernetes {version})"         # /version does not give the OpenShift version
    res = Result("cluster", name or os.environ.get("BIO_CLUSTER_NAME") or "this cluster")
    res.stats = {"platform": "OpenShift" if openshift else "Kubernetes", "version": version}
    res.notes.append(f"Platform: {res.stats['platform']}{f' {version}' if version else ''}")

    checks = [ocp.ClusterAdminBindingChecker(), ocp.NetworkPolicyChecker(), ocp.WorkloadHardeningChecker()]
    if openshift:
        checks += [ocp.KubeadminChecker(), ocp.ApiServerConfigChecker(), ocp.SccChecker(), ocp.RouteTlsChecker()]
    for c in checks:
        res.findings += [from_script_finding(f, "cluster") for f in c.check(client)]
    if not openshift:
        res.findings += _ingress_tls(client) + _pod_security(client)
        res.notes.append("Audit logging and etcd encryption of plain Kubernetes are set on the control plane nodes; the API does not show them, so check those by hand.")
    for f in res.findings:
        f.source = "cluster"
    return res.finish()


def from_report(data: object) -> Result:
    """The JSON of rhel10_bio_check.py or openshift_bio_check.py (--format json)."""
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("not a report of rhel10_bio_check.py or openshift_bio_check.py (use --format json)")
    host = "hostname" in data
    res = Result("host" if host else "cluster", str(data.get("hostname") or data.get("cluster") or "report")[:120])
    for f in data["findings"][:5000]:
        if isinstance(f, dict) and f.get("check_id"):
            res.findings.append(from_script_finding(f, res.kind))
    if data.get("generated_at"):
        res.notes.append(f"Report made at {str(data['generated_at'])[:19].replace('T', ' ')} UTC")
    return res.finish()
