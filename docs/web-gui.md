# Web GUI

![The plan in the web GUI](assets/plan.png)

| Scan | What it does |
|---|---|
| **Git repository** | Clones an https URL, scans it and removes the clone |
| **Upload code** | Files, a folder, or a zip or tar archive |
| **This cluster** | Checks the cluster the app runs in; also on a schedule |
| **Host report** | Makes a plan from the JSON of `rhel10_bio_check.py` |

Scan the same thing again and you see what is new and what is fixed.

![Findings with the code around them](assets/findings.png)

The code itself is not kept, only the lines around findings. The last 200 scans are stored in the
data folder.

## Start it

```bash
docker run -d --name bio -p 127.0.0.1:8080:8080 -v bio-data:/data ghcr.io/jwklijnsma/bio-check-suite
docker exec bio cat /data/web-token
```

Or without a container: `pip install . && bio-suite serve --no-token`. For a cluster, see
[Run in a cluster](kubernetes.md).

## Send reports from hosts

```bash
sudo python3 rhel10_bio_check.py --format json \
  | jq '{type: "report", report: .}' \
  | curl -fsS -H "Authorization: Bearer $BIO_TOKEN" -H "Content-Type: application/json" \
      -d @- https://bio.example.com/api/scans
```

## API

Send the access token as `Authorization: Bearer`.

| Call | What |
|---|---|
| `POST /api/scans` | Start: `{"type": "git", "url": "...", "ref": "..."}`, `{"type": "cluster"}`, or a `report` or `upload` |
| `GET /api/scans` | All scans |
| `GET /api/scans/ID` | One scan, with its plan |
| `GET /api/scans/ID/plan.md` | The plan; also `plan.json` and `plan.sarif` |
| `DELETE /api/scans/ID` | Remove it |
