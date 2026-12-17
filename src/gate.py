from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
from typing import Any

SKIP_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    "build",
    "target",
    "out",
    "dist",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "generated",
}

AUDITABLE_EXTS = {
    ".java",
    ".kt",
    ".kts",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".cs",
}

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{8,}")
TOKEN_RE = re.compile(r"(?i)\b(?:sk_live_|rk_live_|sb_secret_|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})[A-Za-z0-9_-]*\b")

PAYMENT_CALL_RE = re.compile(
    r"(?i)\b(?:charges\.create|paymentIntents\.create|PaymentIntent\.create|refunds\.create|transfers\.create|payouts\.create|stripe\.Charge\.create|stripe\.PaymentIntent\.create|adyen\.payments|paypal\.capture|chargeCard|capturePayment|processPayment|executePayout)\s*\("
)
IDEM_GUARD_RE = re.compile(r"(?i)\b(?:idempotency[_-]?key|Idempotency-Key|RequestOptions|dedup|dedupe|deduplicate|on\s+conflict\s+do\s+nothing|insertIfAbsent|processedEvent|event_id)\b")
RETRY_DECORATOR_RE = re.compile(r"(?i)(?:@Retryable|@retry\s*\(|RetryTemplate|RetryConfig|retry\.Do|tenacity)")
NONIDEM_MUTATION_RE = re.compile(r"(?i)\b(?:\.post\s*\(|HttpPost|PostMapping|createOrder|chargeCard|debitAccount|sendInvoice|createPayment|transfers\.create|charges\.create)\b")
MQ_CONSUMER_RE = re.compile(r"""(?i)(?:@KafkaListener|@RabbitListener|@SqsListener|sqs\.receive_message|consumer\.on\s*\(\s*["']message["']|Consume\s*\()""")
SIDE_EFFECT_RE = re.compile(r"(?i)\b(?:save|insert|update|delete|charge|debit|transfer|publish|sendEmail|sendMessage|execute|createOrder|createPayment)\s*\(")

UNBOUNDED_LOOP_RE = re.compile(r"(?i)^\s*(?:while\s*\(\s*true\s*\)|while\s+True\s*:|for\s*\{\s*)$")
LOOP_BOUND_RE = re.compile(r"(?i)\b(?:maxRetries|max_retries|maxAttempts|max_attempts|attempts?\s*<|retries\s*<|attempt\s*>=|retries\s*>=|MAX_ATTEMPTS|MAX_RETRIES|ctx\.Done\(\))\b")
FIXED_SLEEP_RE = re.compile(r"(?i)\b(?:Thread\.sleep|time\.sleep|time\.Sleep|await\s+sleep|setTimeout)\s*\(\s*\d+")
RETRY_CONTEXT_RE = re.compile(r"(?i)\b(?:retry|retries|attempt|attempts|backoff|catch|except|recover)\b")
BACKOFF_JITTER_RE = re.compile(r"(?i)\b(?:jitter|random|exponential|multiplier|wait_exponential|wait_random|intervalFunction|ExponentialBackoff|fullJitter)\b")
FIXED_RETRY_CFG_RE = re.compile(r"(?i)(?:@Retryable\b(?![^\n]*(?:multiplier|random))|wait_fixed\s*\(|RetryConfig[^\n]*\.waitDuration\s*\()")
RETRY_4XX_RE = re.compile(r"(?i)(?:retry|retries|Retryable|retry_if)[^\n]*(?:400|401|403|404|422|IllegalArgumentException|BadRequest|ValidationError)")

PY_REQUESTS_RE = re.compile(r"\brequests\.(?:get|post|put|delete|patch|head|request)\s*\(")
PY_URLOPEN_RE = re.compile(r"\burllib\.request\.urlopen\s*\(")
GO_HTTP_CALL_RE = re.compile(r"\bhttp\.(?:Get|Post|PostForm|Head)\s*\(|\bhttp\.DefaultClient\b|&http\.Client\s*\{\s*\}")
JS_HTTP_CALL_RE = re.compile(r"\b(?:fetch|axios\.(?:get|post|put|delete|patch|request))\s*\(")
JAVA_HTTP_CALL_RE = re.compile(r"\b(?:HttpClient\.newHttpClient\s*\(\s*\)|new\s+RestTemplate\s*\(\s*\)|new\s+OkHttpClient\s*\(\s*\))")
TIMEOUT_GUARD_RE = re.compile(r"(?i)\b(?:timeout|connectTimeout|readTimeout|callTimeout|writeTimeout|AbortSignal\.timeout|signal\s*:|Timeout\s*:|WithTimeout|SetConnectTimeout|SetReadTimeout)\b")

UNTIMED_LOCK_WAIT_RE = re.compile(r"\b(?:lock\.lock|mutex\.lock|semaphore\.acquire|latch\.await|future\.get|completableFuture\.get|CompletableFuture\.[^\n]*\.get)\s*\(\s*\)")
UNBOUNDED_EXEC_RE = re.compile(r"\b(?:Executors\.newCachedThreadPool\s*\(\s*\)|Executors\.newFixedThreadPool\s*\(|new\s+LinkedBlockingQueue\s*<[^>]*>\s*\(\s*\)|ThreadPoolExecutor\s*\(\s*\))")

TX_START_RE = re.compile(r"(?i)(?:@Transactional\b|transactionTemplate\.execute|prisma\.\$transaction|sequelize\.transaction|\.BeginTx?\s*\(|tx\.Begin\s*\()")
EXTERNAL_IO_RE = re.compile(r"(?i)\b(?:restTemplate\.|webClient\.|httpClient\.|feignClient\.|okHttpClient\.|requests\.|axios\.|fetch\s*\(|grpcClient\.|stripe\.|http\.(?:Get|Post|Do))\b")
SPRING_AOP_ANNO_RE = re.compile(r"^\s*@(?:Transactional|Async|Retryable|CircuitBreaker)\b")
JVM_METHOD_DECL_RE = re.compile(r"(?:fun|public|protected|private)\s+(?:[A-Za-z0-9_<>,?\[\]\s]+\s+)?([a-zA-Z_][A-Za-z0-9_]*)\s*\(")
TX_SWALLOW_CATCH_RE = re.compile(r"(?i)\bcatch\s*\([^)]*\)\s*\{")

PY_ASYNC_DEF_RE = re.compile(r"^\s*async\s+def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(")
PY_BLOCKING_CALL_RE = re.compile(r"\b(?:time\.sleep\s*\(|requests\.(?:get|post|put|delete|patch|request)\s*\(|urllib\.request\.urlopen\s*\(|subprocess\.(?:run|call|check_output)\s*\()")
JS_ASYNC_FN_RE = re.compile(r"\basync\s+(?:function\b|\([^)]*\)\s*=>|[A-Za-z_][A-Za-z0-9_]*\s*\()")
JS_BLOCKING_CALL_RE = re.compile(r"\b(?:fs\.readFileSync|fs\.writeFileSync|child_process\.execSync|child_process\.spawnSync|crypto\.pbkdf2Sync|zlib\.gzipSync)\s*\(")
GO_RES_CALL_RE = re.compile(r"\b(?:http\.(?:Get|Post|PostForm)|[A-Za-z_][A-Za-z0-9_]*\.Do)\s*\(")
GO_DB_QUERY_RE = re.compile(r"\b(?:db|tx|conn|pool)\.Query(?:Context)?\s*\(")
GO_GOROUTINE_RE = re.compile(r"^\s*go\s+func\s*\(")
GO_LOOP_RE = re.compile(r"^\s*for\b")
GO_CONC_LIMIT_RE = re.compile(r"(?i)\b(?:SetLimit|sem\s*<-|semaphore|errgroup|ctx\.Done\(\)|workerPool)\b")
GO_HTTP_HANDLER_RE = re.compile(r"\bhttp\.ResponseWriter\b")
GO_CTX_BG_RE = re.compile(r"\bcontext\.(?:Background|TODO)\s*\(\s*\)")
REACTIVE_BLOCK_RE = re.compile(r"(?:\.flatMap\s*\(|\.map\s*\()[^\n]*(?:\.block\s*\(|\.join\s*\()")
SYNC_BLOCK_RE = re.compile(r"\bsynchronized\s*\(")

SKIP_PREFIXES = ("//", "#", "/*", "*", "--")


def redact(text: str) -> str:
    if not text:
        return text
    out = JWT_RE.sub("[REDACTED_JWT]", text)
    return TOKEN_RE.sub("[REDACTED_TOKEN]", out)


def fingerprint(rule_id: str, rel_path: str, evidence: str) -> str:
    norm = re.sub(r"\s+", " ", evidence.strip())[:180]
    digest = hashlib.sha256(f"{rule_id}|{rel_path.replace(chr(92), '/')}|{norm}".encode("utf-8")).hexdigest()[:16].upper()
    return f"FC-{digest}"


def is_auditable(rel_path: str) -> bool:
    low = rel_path.lower().replace("\\", "/")
    if low.endswith(".faultchoke.yml") or low.endswith(".faultchoke-baseline.json"):
        return False
    return pathlib.Path(low).suffix in AUDITABLE_EXTS


def load_baseline(root: pathlib.Path) -> set[str]:
    bf = root / ".faultchoke-baseline.json"
    if not bf.is_file():
        return set()
    try:
        data = json.loads(bf.read_text(encoding="utf-8"))
        return {str(x).strip() for x in data.get("findingIds", []) if str(x).strip()}
    except Exception:
        return set()


def run_git(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""


def resolve_base_ref(root: pathlib.Path, requested: str) -> str | None:
    candidates: list[str] = []
    if requested.strip():
        candidates.append(requested.strip())
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main", "origin/master", "master", "HEAD~1"])
    for ref in candidates:
        if ref.startswith("-"):
            continue
        rc, _ = run_git(root, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def parse_unified_diff(raw: str) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    for line in raw.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+++ "):
            cand = line[4:].strip()
            if cand != "/dev/null":
                cur_file = cand[2:] if cand.startswith("b/") else cand
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                cur_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file:
                ln = cur_line if cur_line > 0 else 1
                out.setdefault(cur_file, []).append((ln, line[1:]))
                cur_line = ln + 1
        elif line.startswith(" "):
            if cur_line > 0:
                cur_line += 1
    return out


def collect_workspace_lines(target: pathlib.Path, root: pathlib.Path) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    if target.is_file():
        rel = str(target.relative_to(root) if target.is_relative_to(root) else target.name).replace("\\", "/")
        if is_auditable(rel):
            out[rel] = [(i + 1, l) for i, l in enumerate(target.read_text(encoding="utf-8", errors="ignore").splitlines())]
        return out
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = pathlib.Path(dirpath) / fn
            try:
                rel = str(fp.relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp).replace("\\", "/")
            if not is_auditable(rel) or fp.stat().st_size > 512 * 1024:
                continue
            out[rel] = [(i + 1, l) for i, l in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines())]
    return out


def collect_diff_lines(root: pathlib.Path, base_ref: str) -> dict[str, list[tuple[int, str]]]:
    rc, is_repo = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or is_repo.strip() != "true":
        return collect_workspace_lines(root, root)
    resolved = resolve_base_ref(root, base_ref)
    if resolved:
        rc_mb, mb = run_git(root, ["merge-base", resolved, "HEAD"])
        base_oid = mb.strip() if rc_mb == 0 and mb.strip() else resolved
        rc_d, diff_out = run_git(root, ["diff", "-U0", "--no-color", f"{base_oid}...HEAD"])
        if rc_d == 0 and diff_out.strip():
            return {k: v for k, v in parse_unified_diff(diff_out).items() if is_auditable(k)}
    rc_w, work_out = run_git(root, ["diff", "-U0", "--no-color", "HEAD"])
    if rc_w == 0 and work_out.strip():
        return {k: v for k, v in parse_unified_diff(work_out).items() if is_auditable(k)}
    return {}


def audit_lines(file_map: dict[str, list[tuple[int, str]]], baseline: set[str]) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    folded = 0

    for rel_path, lines in sorted(file_map.items()):
        ext = pathlib.Path(rel_path).suffix.lower()
        is_py = ext == ".py"
        is_go = ext == ".go"
        is_js = ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
        is_jvm = ext in {".java", ".kt", ".kts"}

        aop_methods: set[str] = set()
        if is_jvm:
            for i, (_, content) in enumerate(lines):
                if SPRING_AOP_ANNO_RE.search(content):
                    for k in range(i + 1, min(len(lines), i + 5)):
                        m = JVM_METHOD_DECL_RE.search(lines[k][1])
                        if m:
                            aop_methods.add(m.group(1))
                            break

        def win(idx: int, before: int, after: int) -> str:
            lo = max(0, idx - before)
            hi = min(len(lines), idx + after + 1)
            return "\n".join(lines[k][1] for k in range(lo, hi))

        def add(rule_id: str, sev: str, mode: str, title: str, msg: str, ln: int, ev: str, fix: str) -> None:
            nonlocal folded
            clean_ev = redact(ev.strip())[:200]
            fid = fingerprint(rule_id, rel_path, clean_ev)
            if fid in seen:
                return
            seen.add(fid)
            if fid in baseline:
                folded += 1
                return
            findings.append(
                {
                    "id": fid,
                    "ruleId": rule_id,
                    "severity": sev,
                    "outageMode": mode,
                    "title": title,
                    "message": msg,
                    "filePath": rel_path,
                    "line": ln,
                    "evidence": clean_ev,
                    "fix": fix,
                }
            )

        in_tx = 0
        tx_rollback = False
        in_py_async = 0
        py_async_indent = -1
        in_js_async = 0
        in_go_handler = 0
        in_go_loop = 0

        for idx, (ln, raw) in enumerate(lines):
            st = raw.strip()
            if not st or st.startswith(SKIP_PREFIXES):
                if in_tx > 0:
                    in_tx -= 1
                if in_js_async > 0:
                    in_js_async -= 1
                if in_go_handler > 0:
                    in_go_handler -= 1
                if in_go_loop > 0:
                    in_go_loop -= 1
                continue

            indent = len(raw) - len(raw.lstrip(" \t"))
            if is_py and in_py_async > 0 and indent <= py_async_indent and not st.startswith("@"):
                in_py_async = 0
                py_async_indent = -1

            if TX_START_RE.search(raw):
                in_tx = 14
                tx_rollback = "rollbackfor" in raw.lower()
            elif in_tx > 0:
                in_tx -= 1

            if is_py and PY_ASYNC_DEF_RE.search(raw):
                in_py_async = 20
                py_async_indent = indent
            if is_js and JS_ASYNC_FN_RE.search(raw):
                in_js_async = 14
            elif in_js_async > 0:
                in_js_async -= 1
            if is_go and GO_HTTP_HANDLER_RE.search(raw):
                in_go_handler = 14
            elif in_go_handler > 0:
                in_go_handler -= 1
            if is_go and GO_LOOP_RE.search(raw):
                in_go_loop = 8
            elif in_go_loop > 0:
                in_go_loop -= 1

            local_w = win(idx, 3, 5)
            wide_w = win(idx, 6, 10)

            if PAYMENT_CALL_RE.search(raw) and not IDEM_GUARD_RE.search(local_w):
                add(
                    "FC-IDEM-PAYMENT-KEY",
                    "CRITICAL",
                    "Payment Double-Charge",
                    "Payment charge/payout mutation missing Idempotency-Key",
                    "Network retries without a deterministic Idempotency-Key duplicate financial charges.",
                    ln,
                    st,
                    "Pass a deterministic Idempotency-Key derived from the order or invoice ID.",
                )

            if RETRY_DECORATOR_RE.search(raw):
                fwd = win(idx, 0, 8)
                if NONIDEM_MUTATION_RE.search(fwd) and not IDEM_GUARD_RE.search(fwd):
                    add(
                        "FC-IDEM-RETRY-NONIDEM",
                        "HIGH",
                        "Payment Double-Charge",
                        "Automatic retry wraps non-idempotent POST/payment mutation",
                        "Retrying a mutating endpoint after timeout duplicates orders or debits.",
                        ln,
                        st,
                        "Attach an Idempotency-Key header or outbox dedup key before enabling retries.",
                    )

            if MQ_CONSUMER_RE.search(raw):
                fwd = win(idx, 0, 10)
                if SIDE_EFFECT_RE.search(fwd) and not IDEM_GUARD_RE.search(fwd):
                    add(
                        "FC-IDEM-CONSUMER-NO-DEDUP",
                        "HIGH",
                        "Payment Double-Charge",
                        "At-least-once queue consumer mutates state without deduplication",
                        "Broker redeliveries duplicate DB writes or charges without an idempotent consumer table.",
                        ln,
                        st,
                        "Guard side effects with INSERT ... ON CONFLICT DO NOTHING on eventId/messageId.",
                    )

            if UNBOUNDED_LOOP_RE.search(raw):
                fwd = win(idx, 0, 10)
                if RETRY_CONTEXT_RE.search(fwd) and not LOOP_BOUND_RE.search(fwd):
                    add(
                        "FC-RETRY-UNBOUNDED",
                        "CRITICAL",
                        "Thundering-Herd Retry Storm",
                        "Unbounded retry loop without max-attempts ceiling",
                        "Infinite retry loops turn partial slowdowns into full cascading outages.",
                        ln,
                        st,
                        "Cap retries with maxAttempts (3-5) plus exponential backoff and jitter.",
                    )

            if FIXED_RETRY_CFG_RE.search(raw) and not BACKOFF_JITTER_RE.search(local_w):
                add(
                    "FC-RETRY-FIXED-SLEEP",
                    "CRITICAL",
                    "Thundering-Herd Retry Storm",
                    "Fixed-interval retry without exponential backoff and jitter",
                    "Synchronized fixed retries create thundering-herd spikes against recovering services.",
                    ln,
                    st,
                    "Enable exponential backoff with randomized full jitter.",
                )
            elif FIXED_SLEEP_RE.search(raw) and RETRY_CONTEXT_RE.search(wide_w) and not BACKOFF_JITTER_RE.search(wide_w):
                add(
                    "FC-RETRY-FIXED-SLEEP",
                    "CRITICAL",
                    "Thundering-Herd Retry Storm",
                    "Constant sleep inside retry handler causes thundering-herd storm",
                    "Constant retry sleep synchronizes retry bursts across every replica.",
                    ln,
                    st,
                    "Replace constant sleep with capped exponential backoff plus random jitter.",
                )

            if RETRY_4XX_RE.search(raw):
                add(
                    "FC-RETRY-CLIENT-ERRORS",
                    "HIGH",
                    "Thundering-Herd Retry Storm",
                    "Retrying non-transient 4xx client or validation errors",
                    "4xx client and validation faults do not self-heal on retry.",
                    ln,
                    st,
                    "Restrict retries to transient transport faults, HTTP 429, and 502/503/504.",
                )

            no_timeout = (
                (is_py and (PY_REQUESTS_RE.search(raw) or PY_URLOPEN_RE.search(raw)))
                or (is_go and GO_HTTP_CALL_RE.search(raw))
                or (is_js and JS_HTTP_CALL_RE.search(raw))
                or (is_jvm and JAVA_HTTP_CALL_RE.search(raw))
            )
            if no_timeout and not TIMEOUT_GUARD_RE.search(win(idx, 1, 3)):
                add(
                    "FC-TIMEOUT-HTTP-MISSING",
                    "CRITICAL",
                    "Thread & Socket Exhaustion",
                    "Outbound HTTP call missing explicit connect/read timeout",
                    "Default HTTP clients wait indefinitely on half-open sockets and exhaust worker pools.",
                    ln,
                    st,
                    "Configure explicit connect and read/overall timeouts on every HTTP call.",
                )

            if UNTIMED_LOCK_WAIT_RE.search(raw):
                add(
                    "FC-TIMEOUT-LOCK-WAIT",
                    "HIGH",
                    "Thread & Socket Exhaustion",
                    "Untimed lock acquisition or blocking Future.get() / await()",
                    "Blocking indefinitely parks worker threads forever during downstream stalls.",
                    ln,
                    st,
                    "Use bounded tryLock(timeout), Future.get(timeout), or await(timeout).",
                )

            if UNBOUNDED_EXEC_RE.search(raw):
                add(
                    "FC-POOL-UNBOUNDED-EXEC",
                    "CRITICAL",
                    "Thread & Socket Exhaustion",
                    "Unbounded thread pool or unbounded task queue risks OOM crash",
                    "Unbounded thread pools or queues exhaust OS threads and heap under backpressure.",
                    ln,
                    st,
                    "Use a bounded ThreadPoolExecutor with explicit queue cap and rejection policy.",
                )

            if in_tx > 0 and not TX_START_RE.search(raw) and EXTERNAL_IO_RE.search(raw):
                add(
                    "FC-TX-EXTERNAL-IO",
                    "CRITICAL",
                    "DB Connection-Pool Starvation",
                    "External network/RPC call executed inside active database transaction",
                    "Holding DB connections across slow network I/O starves the connection pool.",
                    ln,
                    st,
                    "Move external HTTP/RPC calls outside @Transactional or use the outbox pattern.",
                )

            if is_jvm and aop_methods:
                decl_m = JVM_METHOD_DECL_RE.search(raw)
                decl_name = decl_m.group(1) if decl_m else ""
                for m_name in aop_methods:
                    if m_name != decl_name and re.search(rf"(?:this\.|(?<![A-Za-z0-9_.])){re.escape(m_name)}\s*\(", raw):
                        add(
                            "FC-TX-SELF-INVOCATION",
                            "HIGH",
                            "DB Connection-Pool Starvation",
                            f"Same-class self-invocation bypasses Spring proxy for '{m_name}()'",
                            "Calling @Transactional/@Retryable/@Async via this bypasses the AOP proxy.",
                            ln,
                            st,
                            f"Extract '{m_name}()' into a separate Spring bean or use TransactionTemplate.",
                        )

            if in_tx > 0 and TX_SWALLOW_CATCH_RE.search(raw):
                cw = win(idx, 0, 3).lower()
                if ("throw " not in cw and "setrollbackonly" not in cw) or not tx_rollback:
                    add(
                        "FC-TX-BROAD-SWALLOW",
                        "HIGH",
                        "DB Connection-Pool Starvation",
                        "Exception swallowed inside @Transactional prevents rollback",
                        "Swallowing exceptions inside a transaction commits partial corrupt state.",
                        ln,
                        st,
                        "Set rollbackFor = Exception.class and rethrow or mark rollback-only.",
                    )

            if is_py and in_py_async > 0 and PY_BLOCKING_CALL_RE.search(raw):
                add(
                    "FC-ASYNC-EVENTLOOP-BLOCK",
                    "CRITICAL",
                    "Event-Loop / Goroutine Collapse",
                    "Synchronous blocking call inside Python async def freezes event loop",
                    "time.sleep(), requests.*, or subprocess.run() stalls every concurrent coroutine.",
                    ln,
                    st,
                    "Use asyncio.sleep, httpx.AsyncClient, or asyncio.to_thread().",
                )

            if is_js and in_js_async > 0 and JS_BLOCKING_CALL_RE.search(raw):
                add(
                    "FC-ASYNC-EVENTLOOP-BLOCK",
                    "CRITICAL",
                    "Event-Loop / Goroutine Collapse",
                    "Synchronous *Sync I/O call inside async handler blocks Node event loop",
                    "*Sync APIs freeze concurrent connections on the Node event-loop thread.",
                    ln,
                    st,
                    "Use async fs.promises or non-blocking crypto/child_process APIs.",
                )

            if is_go and GO_RES_CALL_RE.search(raw) and "Body.Close()" not in win(idx, 0, 6):
                add(
                    "FC-GO-RESP-BODY-LEAK",
                    "CRITICAL",
                    "Thread & Socket Exhaustion",
                    "Go HTTP response missing defer resp.Body.Close() leaks TCP sockets",
                    "Unclosed resp.Body exhausts file descriptors and breaks keep-alive pooling.",
                    ln,
                    st,
                    "Register defer resp.Body.Close() immediately after checking err.",
                )
            elif is_go and GO_DB_QUERY_RE.search(raw) and ".Close()" not in win(idx, 0, 6):
                add(
                    "FC-GO-RESP-BODY-LEAK",
                    "CRITICAL",
                    "DB Connection-Pool Starvation",
                    "Go database Query missing defer rows.Close() leaks DB connections",
                    "Unclosed sql.Rows pins pooled database connections until queries stall.",
                    ln,
                    st,
                    "Register defer rows.Close() immediately after checking Query err.",
                )

            if is_go and in_go_loop > 0 and GO_GOROUTINE_RE.search(raw) and not GO_CONC_LIMIT_RE.search(wide_w):
                add(
                    "FC-GO-GOROUTINE-UNBOUNDED",
                    "HIGH",
                    "Event-Loop / Goroutine Collapse",
                    "Unbounded go func() spawned inside loop without concurrency limit",
                    "Unbounded goroutine fan-out triggers OOM spikes and downstream saturation.",
                    ln,
                    st,
                    "Bound fan-out with errgroup.SetLimit(n) or a buffered semaphore channel.",
                )

            if is_go and in_go_handler > 0 and GO_CTX_BG_RE.search(raw):
                add(
                    "FC-GO-GOROUTINE-UNBOUNDED",
                    "HIGH",
                    "Event-Loop / Goroutine Collapse",
                    "context.Background() inside HTTP handler drops client cancellation",
                    "Ignoring r.Context() leaks goroutines and DB queries after client disconnect.",
                    ln,
                    st,
                    "Derive context.WithTimeout(r.Context(), ...) from the request context.",
                )

            if len(SYNC_BLOCK_RE.findall(raw)) >= 2 or REACTIVE_BLOCK_RE.search(raw):
                add(
                    "FC-CONC-DEADLOCK-ORDER",
                    "CRITICAL",
                    "Event-Loop / Goroutine Collapse",
                    "Nested lock acquisition or reactive .block()/.join() deadlock trap",
                    "Nested locks risk AB-BA deadlocks and reactive .block() starves Netty threads.",
                    ln,
                    st,
                    "Use ordered tryLock timeouts or non-blocking reactive composition.",
                )

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["filePath"], f["line"]))
    return findings, folded


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules_map.setdefault(
            f["ruleId"],
            {"id": f["ruleId"], "shortDescription": {"text": f["title"]}, "help": {"text": f["fix"]}},
        )
        level = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": level,
                "message": {"text": redact(f"[{f['outageMode']}] {f['title']}: {f['message']} | Fix: {f['fix']}")},
                "partialFingerprints": {"faultchokeId": f["id"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["filePath"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "FaultChoke Reliability Gate",
                        "informationUri": "https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_summary(verdict: str, files_scanned: int, findings: list[dict[str, Any]], modes_at_risk: int, folded: int) -> str:
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    lines = [
        f"## FaultChoke Distributed Reliability & Concurrency Gate — `{verdict}`",
        "",
        f"- **Files Audited**: {files_scanned} | **Outage Modes at Risk**: {modes_at_risk}/5 | **Active Traps**: {len(findings)} (CRITICAL={crit}, HIGH={high}) | **Baseline Folded**: {folded}",
        "",
    ]
    if not findings:
        lines.append("All checked backend diffs passed with zero payment idempotency, retry-storm, timeout, transaction, or async-concurrency outage traps.")
    else:
        lines.append("| Severity | Outage Mode | Rule | Location | Trap |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in findings[:25]:
            lines.append(f"| `{f['severity']}` | {f['outageMode']} | `{f['ruleId']}` | `{f['filePath']}:{f['line']}` | {f['title']} |")
    lines.extend(
        [
            "",
            "<details><summary>Block 3 AM outage traps locally before commit & in Claude Code / Cursor MCP</summary>",
            "",
            "Install [FaultChoke for JetBrains IDEs (#37470)](https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp) for real-time Commit Dialog blocking, 5-mode Outage Blast-Radius Matrix, and a bundled zero-port `stdio` MCP server.",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_output(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    mode = os.environ.get("FC_MODE", "diff").strip().lower()
    path_arg = os.environ.get("FC_PATH", ".").strip() or "."
    base_ref = os.environ.get("FC_BASE_REF", "").strip()
    sarif_file = os.environ.get("FC_SARIF_FILE", "faultchoke.sarif.json").strip() or "faultchoke.sarif.json"
    fail_on_critical = os.environ.get("FC_FAIL_ON_CRITICAL", "true").strip().lower() == "true"
    write_summary = os.environ.get("FC_WRITE_SUMMARY", "true").strip().lower() == "true"

    root = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target = (root / path_arg).resolve() if not pathlib.Path(path_arg).is_absolute() else pathlib.Path(path_arg).resolve()
    baseline = load_baseline(root)

    if mode == "workspace":
        file_map = collect_workspace_lines(target, root)
    else:
        file_map = collect_diff_lines(root, base_ref)
        if path_arg not in (".", "./"):
            norm_prefix = path_arg.replace("\\", "/").strip("./")
            file_map = {k: v for k, v in file_map.items() if k == norm_prefix or k.startswith(norm_prefix + "/")}

    findings, folded = audit_lines(file_map, baseline)
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    modes_at_risk = len({f["outageMode"] for f in findings})
    verdict = "BLOCK" if crit > 0 else ("WARN" if findings else "PASS")

    sarif_path = pathlib.Path(sarif_file)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    summary_md = render_summary(verdict, len(file_map), findings, modes_at_risk, folded)
    if write_summary:
        gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
        if gh_sum:
            with open(gh_sum, "a", encoding="utf-8") as fh:
                fh.write(summary_md)

    write_output("verdict", verdict)
    write_output("modes-at-risk", str(modes_at_risk))
    write_output("findings-count", str(len(findings)))
    write_output("critical-count", str(crit))
    write_output("sarif-file", str(sarif_path))

    print(f"FAULTCHOKE_VERDICT={verdict} MODES_AT_RISK={modes_at_risk} FILES={len(file_map)} FINDINGS={len(findings)} CRITICAL={crit} FOLDED={folded} SARIF={sarif_path}")
    if fail_on_critical and crit > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
