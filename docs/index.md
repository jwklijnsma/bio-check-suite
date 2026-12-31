# BIO Check Suite

**Check code, clusters and RHEL hosts** against a practical baseline inspired by the Baseline
Informatiebeveiliging Overheid (BIO2), and get a `plan.md` with the steps to fix what it finds.

<div class="grid cards" markdown>

-   :material-monitor-dashboard: **[Web GUI](web-gui.md)**

    Scan a repository, an upload or the cluster, and work through the plan.

-   :material-kubernetes: **[Run in a cluster](kubernetes.md)**

    Helm chart for Kubernetes and OpenShift, with read-only access and single sign-on.

-   :material-code-tags-check: **[Code scanner](code-scanner.md)**

    Secrets, crypto, injection, Ansible, Helm, OpenShift, Docker and CI.

-   :material-clipboard-check: **[The plan](plan.md)**

    What to do first, how, and how to check it.

-   :simple-redhat: **[RHEL 10 host](rhel10.md)**

    SSH, firewall, SELinux, auditd, updates and accounts.

-   :simple-redhatopenshift: **[OpenShift cluster](openshift.md)**

    kubeadmin, RBAC, audit logging, encryption, SCCs, network policies, Route TLS.

</div>

!!! warning "Heuristic checks, not an attestation"
    `control_category` values (*Toegangsbeveiliging*, *Hardening*, *Cryptografie*, …) are
    generic BIO2 categories, not official article or measure numbers. Cross-check findings
    against the BIO2 documents on [bio-overheid.nl](https://www.bio-overheid.nl/).

## How it fits together

```mermaid
flowchart LR
  code[Code<br>git URL, upload, folder] --> scan[Code scanner]
  cluster[Cluster<br>OpenShift or Kubernetes] -- "read-only API" --> live[Cluster checks]
  host[RHEL 10 host] --> script[rhel10_bio_check.py] -- JSON --> plan
  scan --> plan[Plan]
  live --> plan
  plan --> gui[Web GUI]
  plan --> md[plan.md, JSON, SARIF]
```

The scripts `rhel10_bio_check.py`, `openshift_bio_check.py` and `bio_pipeline_check.py` still work on
their own: copy the one you need.
