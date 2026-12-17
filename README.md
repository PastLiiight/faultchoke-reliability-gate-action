# FaultChoke Distributed Reliability & Concurrency Gate (GitHub Action)

100% offline, zero-dependency GitHub Action that blocks 3 AM production outage traps in Pull Requests across **Java, Kotlin, Python, TypeScript/JavaScript, Go, and C#**—and writes clean **GitHub Job Summaries** plus **SARIF 2.1.0** for GitHub Code Scanning with zero PR comment spam.

## What It Catches (16 Deterministic Rules)

- **Payment & Mutation Idempotency**: Payment charges/payouts missing `Idempotency-Key` (`FC-IDEM-PAYMENT-KEY`), retried non-idempotent POST mutations (`FC-IDEM-RETRY-NONIDEM`), and Kafka/SQS/RabbitMQ consumers mutating state without deduplication (`FC-IDEM-CONSUMER-NO-DEDUP`).
- **Retry Storm & Backoff/Jitter**: Unbounded `while(true)`/`for{}` retry loops (`FC-RETRY-UNBOUNDED`), fixed-interval retries without exponential backoff + jitter (`FC-RETRY-FIXED-SLEEP`), and retrying non-transient 4xx errors (`FC-RETRY-CLIENT-ERRORS`).
- **Timeouts & Pool Starvation**: Python `requests`/`urlopen`, Go `http.Client`/`http.Get`, JS/TS `fetch`/`axios`, and Java `HttpClient`/`RestTemplate`/`OkHttpClient` missing explicit timeouts (`FC-TIMEOUT-HTTP-MISSING`), untimed lock/Future waits (`FC-TIMEOUT-LOCK-WAIT`), and unbounded thread pools (`FC-POOL-UNBOUNDED-EXEC`).
- **Transactions & Proxy Pitfalls**: External HTTP/RPC calls inside `@Transactional` / DB transactions (`FC-TX-EXTERNAL-IO`), Spring AOP self-invocation bypassing `@Transactional`/`@Retryable`/`@Async` (`FC-TX-SELF-INVOCATION`), and swallowed exceptions preventing rollback (`FC-TX-BROAD-SWALLOW`).
- **Async Blocking & Concurrency Leaks**: Blocking I/O or `time.sleep` inside Python `async def` / Node `async` handlers (`FC-ASYNC-EVENTLOOP-BLOCK`), unclosed Go `resp.Body` / `sql.Rows` (`FC-GO-RESP-BODY-LEAK`), unbounded loop `go func()` or `context.Background()` in HTTP handlers (`FC-GO-GOROUTINE-UNBOUNDED`), and nested lock / reactive `.block()` deadlocks (`FC-CONC-DEADLOCK-ORDER`).

## Quick Start

```yaml
name: Reliability Gate
on: [pull_request]

jobs:
  faultchoke:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: PastLiiight/faultchoke-reliability-gate-action@v1.0.0
        with:
          mode: diff
          sarif-file: faultchoke.sarif.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: faultchoke.sarif.json
```

## Baseline Debt Freezing

Commit a `.faultchoke-baseline.json` file (matching the JetBrains plugin format `{"findingIds": ["FC-..."]}`) to fold triaged historical reliability debt so CI only blocks newly introduced outage traps.

## Local IDE Pre-Commit Blocking & Zero-Port MCP

Catch outage traps inside **IntelliJ IDEA, PyCharm, WebStorm, GoLand, and Rider** before `git commit` and expose deterministic reliability checks to Claude Code / Cursor over a local zero-port `stdio` MCP server with [FaultChoke for JetBrains IDEs (#37470)](https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp) ([60fps Demo](https://youtu.be/SNnoxRFWKQo)).

## License

MIT — Past Light (`https://pastlight.dev`).
