# The plan

Every scan gives the same kind of plan. Findings with the same cause become one step, and the
steps are in the order to do them: critical and high first, and within that the quick ones first.

```markdown
## Now (critical and high)

### 1. Remove privileged containers

- [ ] Done
- 🟥 critical · `HLM003` · Hardening · ISO 27002 8.2 Privileged access rights · effort: about an hour

**Why:** A privileged container controls the node.

**Where** (1):

- `chart/templates/deployment.yaml:12` `privileged: true`

**Do:**

1. Remove `privileged: true`; add only the capability it needs.
...
```

- **Risk** appears when a step can lock you out or break something.
- **Check** says how you know that it worked.
- **Not checked** lists what the scan could not read, for example because of missing rights. Such a
  scan is never shown as clean.
- Steps you tick off in the GUI are ticked in the downloaded `plan.md` too.

| Format | For |
|---|---|
| `plan.md` | People, a merge request, or a coding agent that carries out the steps |
| `plan.json` | Your own tools |
| `plan.sarif` | GitHub code scanning and other SARIF viewers |

## Control numbers

The number behind ISO 27002 is the control of ISO/IEC 27002:2022 that fits the finding best. Part 2
of BIO2 uses the same numbering. It tells you where to look; it does not show that you comply.

## Suggestions by a local model

With `BIO_OLLAMA_HOST` and `BIO_OLLAMA_MODEL` set, you can let a model add suggestions for your code
to the first 15 steps. It sees the lines around a finding, with secrets masked. It cannot add,
change or remove findings, and the plan is complete without it.
