# Contributing

Bug reports, ideas and pull requests are welcome. For a larger change, open an issue first, so that we agree on the
approach before you spend time on it.

The [developer guide](docs/user-guide/README.md) explains how to run trivy-ui locally. CI runs these checks:

```bash
cd go-server && gofmt -l . && go vet ./... && go test -race ./...
cd trivy-dashboard && npm ci && npm run lint && npm run build
```

- One topic per pull request. Several small ones are merged faster than a large one.
- Add a test for changed server behaviour, and a screenshot for a changed page.
- Keep tokens, registry names and other internal data out of issues, tests and screenshots.
