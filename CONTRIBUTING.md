# Contributing

Bug reports, ideas and pull requests are welcome. For a larger change, open an issue first, so that we agree on the
approach before you spend time on it.

The [developer guide](docs/user-guide/README.md) explains how to run trivy-ui locally. CI runs these checks:

```bash
cd go-server && gofmt -l . && go vet ./... && go test -race ./...
cd trivy-dashboard && npm ci && npm run format:check && npm run lint && npm run build
```

- One topic per pull request. Several small ones are merged faster than a large one.
- Add a test for changed server behaviour, and a screenshot for a changed page.
- Build pages from the [shadcn/ui](https://ui.shadcn.com) components in `src/components/ui`, which stay as its CLI writes
  them, and from the colours in `src/index.css`. The linter reports plain HTML controls and other colours.
- Keep tokens, registry names and other internal data out of issues, tests and screenshots.
