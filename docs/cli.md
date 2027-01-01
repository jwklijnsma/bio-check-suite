# CLI options

## bio-suite

```bash
pip install git+https://github.com/jwklijnsma/bio-check-suite
```

| Command | What |
|---|---|
| `bio-suite scan PATH` | Scan a folder, file, archive or https git URL (`--ref` for a branch or tag) |
| `bio-suite cluster` | Scan the cluster you are logged in to with `oc` or `kubectl` |
| `bio-suite report FILE` | Make a plan from the JSON of one of the scripts |
| `bio-suite serve` | Start the web GUI (`--bind`, `--port`, `--data`, `--no-token`) |

| Flag | Description |
|---|---|
| `-o, --output FILE` | `.md`, `.json` or `.sarif` picks the format, `-` is stdout (default: `plan.md`) |
| `--fail-on {low,medium,high,critical,never}` | Minimum severity that triggers exit code 1 (default: `high`) |
| `--ai` | Add suggestions of a local model |

## Standalone scripts

`rhel10_bio_check.py` and `openshift_bio_check.py`:

| Flag | Description |
|---|---|
| `--format {text,json,html}` | Output format (default: `text`) |
| `-o, --output FILE` | Write report to a file instead of stdout |
| `--fail-on {low,medium,high,critical}` | Minimum severity that triggers exit code 1 (default: `high`) |

`openshift_bio_check.py` additionally accepts `--binary` to point at a
specific `oc`/`kubectl` path.
