# Testing

```bash
pip install -e ".[dev]"
python -m pytest -q
```

The tests need no RHEL host and no cluster: commands are mocked, and the cluster checks run against a
small fake API server. CI also builds the image and installs the chart in a throwaway Kubernetes cluster,
where a real scan has to finish without gaps.
