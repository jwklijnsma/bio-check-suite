"""A small Kubernetes/OpenShift API server and helpers for the app."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

RBAC, NET = "/apis/rbac.authorization.k8s.io/v1", "/apis/networking.k8s.io/v1"


def obj(name, ns=None, labels=None, **rest):
    return {"metadata": {"name": name, **({"namespace": ns} if ns else {}), "labels": labels or {}}, **rest}


def pod(name, ns, privileged=False, host=False):
    return obj(name, ns, spec={"hostNetwork": host, "containers": [{"name": "c", "securityContext": {"privileged": privileged}}]})


class FakeApi:
    def __init__(self, openshift=False):
        self.requests, self.deny = [], set()
        groups = ["apps", "networking.k8s.io"] + (["route.openshift.io", "config.openshift.io"] if openshift else [])
        self.single = {"/apis": {"groups": [{"name": g} for g in groups]}, "/version": {"gitVersion": "v1.34.2"}}
        self.lists = {
            "/api/v1/namespaces": [obj("kube-system"), obj("shop"), obj("blog", labels={"pod-security.kubernetes.io/enforce": "restricted"})],
            "/api/v1/pods": [pod("proxy", "kube-system", True, True), pod("builder", "shop", True), pod("web", "shop", host=True), pod("web", "blog")],
            f"{RBAC}/clusterrolebindings": [
                obj("cluster-admin", roleRef={"name": "cluster-admin"}, subjects=[{"kind": "Group", "name": "system:masters"}]),
                obj("ci-admin", roleRef={"name": "cluster-admin"}, subjects=[{"kind": "ServiceAccount", "name": "ci"}])],
            f"{NET}/networkpolicies": [obj("deny", "blog")],
            f"{NET}/ingresses": [obj("shop", "shop", spec={}), obj("blog", "blog", spec={"tls": [{"hosts": ["b"]}]})]}
        if openshift:
            self.lists["/apis/route.openshift.io/v1/routes"] = [obj("shop", "shop", spec={})]
            self.lists["/apis/security.openshift.io/v1/securitycontextconstraints"] = [obj("custom", allowPrivilegedContainer=True)]
            self.single["/apis/config.openshift.io/v1/apiservers/cluster"] = {"spec": {"audit": {"profile": "None"}}}
            self.single["/api/v1/namespaces/kube-system/secrets/kubeadmin"] = {"kind": "PartialObjectMetadata", "metadata": {"name": "kubeadmin"}}
        api = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlparse(self.path)
                api.requests.append((url.path, dict(self.headers)))
                code, data = 404, {"message": "not found"}
                if self.headers.get("Authorization") != "Bearer sa-token":
                    code = 401
                elif url.path in api.deny:
                    code = 403
                elif url.path in api.single:
                    code, data = 200, api.single[url.path]
                elif url.path in api.lists:         # two per page, so paging is tested as well
                    start = int(parse_qs(url.query).get("continue", ["0"])[0])
                    rows = api.lists[url.path]
                    code, data = 200, {"items": rows[start:start + 2], "metadata": {"continue": str(start + 2) if start + 2 < len(rows) else ""}}
                body = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


@pytest.fixture
def make_api(tmp_path):
    made = []

    def make(openshift=False):
        from biosuite.cluster import ApiClient
        api = FakeApi(openshift)
        made.append(api)
        token = tmp_path / "token"
        token.write_text("sa-token\n")
        return api, ApiClient(api.url, token, True)
    yield make
    for a in made:
        a.srv.shutdown()


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    import os
    for k in list(os.environ):
        if k.startswith("BIO_"):
            monkeypatch.delenv(k)
