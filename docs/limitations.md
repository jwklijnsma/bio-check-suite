# Limitations

- **Code scanner**: it looks at single lines with patterns. It does not follow data through a program,
  so it misses problems and sometimes reports a harmless line. Use it next to CodeQL, Semgrep, Trivy
  or `ansible-lint`, not instead of them. It does not look for known vulnerabilities in dependencies.
- **Code scanner**: it reads the current files, not the git history. Use `gitleaks` for old secrets.
- **Helm templates** are not rendered. Values that arrive through helpers can be missed.
- **Plain Kubernetes**: audit logging and etcd encryption cannot be seen through the API; check them on the
  control plane nodes.
- **Web GUI**: one replica, one scan at a time. Everyone who can log in sees all scans.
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
