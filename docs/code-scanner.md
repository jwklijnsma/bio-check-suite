# Code scanner

```bash
bio-suite scan .                                   # writes plan.md
bio-suite scan https://github.com/org/repo --ref main -o plan.md
bio-suite scan charts.zip -o plan.sarif --fail-on critical
```

Point it at a repository, folder, archive or single file. It works out what each file is, so
there are no separate paths for Ansible, Helm and OpenShift.

## Ansible, Helm and OpenShift

The checks `ANS`, `HLM` and `OCP` come from `bio_pipeline_check.py`, which used to live in its own
repository. The suite adds the line number. The script still works on its own in a pipeline:

```bash
python3 bio_pipeline_check.py --ansible-path ./ansible --helm-path ./charts --fail-on high
```

## Source code

| ID | Severity | Finding | ISO 27002 |
|---|---|---|---|
| `SRC001` | Critical | Private key in the repository | 8.24 |
| `SRC002` | Critical | Access token of a known service in the code | 5.17 |
| `SRC003` | High | Possible hardcoded password, secret or token | 5.17 |
| `SRC004` | High | User name and password inside a URL | 5.17 |
| `SRC010` | High | TLS certificate verification is switched off | 8.24 |
| `SRC011` | Medium | MD5 or SHA-1 is used | 8.24 |
| `SRC012` | High | Broken cipher or mode (DES, RC4 or ECB) | 8.24 |
| `SRC013` | High | A TLS version older than 1.2 is allowed | 8.24 |
| `SRC020` | High | A shell command is built in code (command injection) | 8.28 |
| `SRC021` | High | eval() runs text as code | 8.28 |
| `SRC022` | High | An SQL statement is built from strings (SQL injection) | 8.28 |
| `SRC023` | High | Data is deserialised in a way that can run code | 8.28 |
| `SRC024` | Medium | HTML is written without escaping (cross-site scripting) | 8.28 |
| `SRC030` | Medium | Debug mode is on | 8.31 |
| `SRC031` | Medium | Any website may call this API (CORS *) | 8.3 |
| `SRC032` | High | A firewall rule is open to the whole internet | 8.20 |
| `SRC033` | Medium | Files are made writable for everyone (mode 777) | 8.3 |
| `SRC034` | Medium | A script from the internet is run without checking it | 8.32 |
| `SRC035` | High | The container runtime socket is mounted (full control of the host) | 8.2 |

## Dockerfiles, Compose, CI and the repository

| ID | Severity | Finding | ISO 27002 |
|---|---|---|---|
| `DKR001` | Medium | Base image has no fixed version | 8.32 |
| `DKR002` | Medium | The container runs as root (no USER in the final stage) | 8.2 |
| `DKR003` | High | A secret is baked into the image with ENV or ARG | 5.17 |
| `DKR004` | Low | ADD downloads a file without checking it | 8.32 |
| `CMP001` | High | A Compose service runs privileged | 8.2 |
| `CMP002` | Medium | A Compose service uses the network of the host | 8.22 |
| `CMP003` | Medium | Image has no fixed version | 8.32 |
| `CIC001` | Low | Action is not pinned to a commit | 8.32 |
| `CIC002` | High | pull_request_target checks out the code of the pull request with access to secrets | 8.2 |
| `CIC003` | Low | The workflow does not limit its token (no permissions block) | 8.2 |
| `CIC004` | High | Text of an issue or pull request is pasted into a script | 8.28 |
| `CIC005` | Medium | CI image has no fixed version | 8.32 |
| `GOV001` | Low | No SECURITY.md: nobody can see how to report a leak | 5.24 |
| `GOV002` | Low | No automatic dependency updates (Renovate or Dependabot) | 8.8 |

Findings in tests and examples get severity low, except real keys and tokens.

## Accept a finding

Put the rule in a comment on the line, or on the line above it:

```python
digest = hashlib.md5(data).hexdigest()  # bio-ignore: SRC011
```

Leave out files or folders with a `.bioignore` file in the root, one glob per line. The report
always says how much was left out.

## Secrets in reports

Passwords, keys and tokens are replaced by `***` before anything is stored, shown or sent to a
model.
