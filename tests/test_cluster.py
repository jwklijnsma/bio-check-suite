import json

import pytest

from biosuite import cluster
from biosuite.plan import build, to_markdown


def test_kubernetes(make_api):
    api, client = make_api()
    res = cluster.scan(client, "test")
    got = {(f.rule, f.target) for f in res.findings}
    assert got == {("OCPL002", "clusterrolebinding/ci-admin"), ("OCPL006", "networkpolicy"), ("OCPL008", "pod"), ("OCPL009", "pod"),
                   ("K8SL001", "ingress/shop (shop)"), ("K8SL002", "namespace/shop")}
    assert res.stats == {"platform": "Kubernetes", "version": "v1.34.2"}
    assert not build(res)["gaps"]


def test_openshift(make_api):
    api, client = make_api(openshift=True)
    res = cluster.scan(client)
    assert {"OCPL001", "OCPL003", "OCPL004", "OCPL005", "OCPL007"} <= {f.rule for f in res.findings}
    assert not {f.rule for f in res.findings} & {"K8SL001", "K8SL002"}
    accept = [h["Accept"] for p, h in api.requests if p.endswith("/kubeadmin")]
    assert accept == [cluster.METADATA_ONLY]        # never the contents of the secret


def test_no_access_is_a_gap_not_a_pass(make_api):
    api, client = make_api()
    api.deny = {"/api/v1/pods", "/apis/networking.k8s.io/v1/ingresses"}
    p = build(cluster.scan(client))
    assert len(p["gaps"]) == 2 and "no read access" in p["gaps"][0]
    assert "This scan is not complete" in to_markdown(p)


def test_unreachable_api_fails(make_api):
    api, client = make_api()
    api.srv.shutdown()
    api.srv.server_close()
    with pytest.raises(cluster.ClusterError):
        cluster.scan(client)


def test_host_report():
    from rhel10_bio_check import Finding, Severity, format_json
    text = format_json([Finding("RHL003", "Toegangsbeveiliging", Severity.CRITICAL, "m", "/etc/ssh/sshd_config"),
                        Finding("RHL054", "Toegangsbeveiliging", Severity.INFO, "geen leesrechten", "/etc/shadow")], "web01")
    p = build(cluster.from_report(json.loads(text)))
    assert (p["kind"], p["name"], [s["rule"] for s in p["steps"]], len(p["gaps"])) == ("host", "web01", ["RHL003"], 1)
    for bad in ([], {}, {"findings": 1}):
        with pytest.raises(ValueError):
            cluster.from_report(bad)


def test_ssh_first_value_wins_and_match_is_not_global(tmp_path):
    from rhel10_bio_check import SshChecker, read_sshd_config
    main = tmp_path / "sshd_config"
    main.write_text("PasswordAuthentication yes\nX11Forwarding no\nMatch User backup\n  PermitRootLogin yes\n")
    d = tmp_path / "sshd_config.d"
    d.mkdir()
    (d / "00-bio.conf").write_text("PasswordAuthentication no\nX11Forwarding no\n")
    (d / "50-redhat.conf").write_text("X11Forwarding yes\n")
    assert read_sshd_config(main) == {"passwordauthentication": "no", "x11forwarding": "no"}
    assert "RHL004" not in {f.check_id for f in SshChecker().check(main)}
