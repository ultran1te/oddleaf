# Evaluate Oddleaf on a service you know

Pick one API whose normal activity you can explain. An invoice service with a known weekly export teaches you more than a large log with no context.

## Replay a log locally

Use an approved, sanitized copy of an access log. Remove credentials, personal data and sensitive URL values at the source. The replay runs locally without placing a proxy in front of your service.

From the repository root, build the collector with Go 1.27.5 or later. Install uv for the Python engine. In a private working directory, prepare a sample called `access.log`. Point `LOG` at that file.

```sh
(cd collector && go build -o bin/oddleaf-collector ./cmd/oddleaf-collector)
LOG=/path/to/access.log
collector/bin/oddleaf-collector ingest-log --input "$LOG" --format auto --dry-run
```

Review the recognized fields. If detection of the input format fails, choose `nginx`, `envoy`, `traefik`, `caddy`, `alb` or `cloudflare`. Check that your log has timestamps, methods, paths and response codes before interpreting gaps.

```sh
umask 077
RUN=$(mktemp -d)
collector/bin/oddleaf-collector ingest-log --input "$LOG" --format auto \
  --service invoices --out "$RUN/events.ndjson.gz"
(cd engine && uv run --frozen python -m oddleaf_engine.replay \
  --input "$RUN/events.ndjson.gz" --alerts-out "$RUN/alerts.ndjson" \
  --stats-out "$RUN/stats.json" --report "$RUN/report.html")
echo "$RUN/report.html"
```

Open the report locally. Keep the directory private and delete it when your retention window ends. A single run uses a fresh key by default. Supply the same private `ODDLEAF_HASH_SALT` to compare identities across multiple imports.

Offline logs can show sequences and volume changes. They cannot prove who authenticated or which tenant owned a record. Test those questions separately with [verified identity](identity.md).

## Decide whether it earns a place on call

1. **Write down expected activity first.** Include routine exports, support shifts and scheduled maintenance. Reserve a later period for evaluation.
2. **Check coverage.** Compare input counts with normalized events. Record dropped requests and how many requests have verified identities. Investigate gaps before interpreting silence.
3. **Review alerts without paging anyone.** Count distinct investigations per service per day. Label each as a threat, expected activity, false alarm or still unknown. Count duplicate alerts separately.
4. **Look for misses.** Check known incidents and a sample of quiet periods against application records. Measure time from the first relevant request to the first useful alert.

Set an acceptable review workload before looking at the results. Unknown cases should stay visible in your report. Avoid quoting a detection rate without independently labeled incidents and a denominator.

The [integration suite](../CONTRIBUTING.md) checks software behavior with controlled inputs. Its pass rate cannot tell you how often your team will get paged.
