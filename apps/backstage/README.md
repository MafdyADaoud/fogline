# Fogline Backstage Plugin (`@fogline/backstage-plugin`)

Aggregate-only comprehension health plugin for Backstage catalog entities (`P5-06`).

- **Zero runtime npm dependencies.**
- **Privacy by construction:** accepts both `.fogline/ide-snapshot.json` (explicitly stripping `my_signals` and any member/score fields) and `fogline otel --out` OpenTelemetry OTLP/HTTP JSON (`ExportMetricsServiceRequest`). Never surfaces member IDs, names, emails, individual scores, `best_score`, self-check answers, or source code snippets.
- **XSS-safe rendering:** `renderFoglineCardHtml` strictly escapes every interpolated string.

## Entity annotations

Add any of the following annotations to a Backstage `catalog-info.yaml`:

```yaml
metadata:
  annotations:
    fogline.io/repo: acme/payments
    fogline.io/module: src/payments          # optional path prefix filter
    fogline.io/snapshot-path: .fogline/ide-snapshot.json  # optional
    fogline.io/otlp-service: payments-api    # optional
```

## Exports

- `foglinePlugin` — plugin metadata descriptor (`id: "fogline"`)
- `EntityFoglineCard` — entity card descriptor bound to `isFoglineAvailable`
- `isFoglineAvailable(entity)` — checks for `fogline.io/*` annotations
- `getFoglineEntityConfig(entity)` — extracts validated annotation configuration
- `parseAggregateSnapshot(rawJson)` / `loadAggregateSnapshotFile(path)` — strips `my_signals` and any non-aggregate fields
- `parseOtlpMetricsPayload(rawJson)` / `loadOtlpMetricsFile(path)` — loads `fogline otel --out` JSON
- `buildEntityFoglineCardModel(entity, source)` — computes Understanding Coverage %, AI share %, critical modules covered/uncovered, total debt, and ranked uncovered critical modules
- `renderFoglineCardHtml(model)` — renders an HTML-escaped aggregate-only card

## Tests

```bash
cd apps/backstage
npm test
```

With Node 22.6+ / 24+, `node --test test/backstage.test.mjs` runs directly against the TypeScript sources with zero installed dependencies. If `typescript` is installed, run `npm run compile` to emit `out/`.
