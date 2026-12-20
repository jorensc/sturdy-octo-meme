import argparse
import csv
import getpass
import hashlib
import json
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_PROMPT_PATH = BASE_DIR / "prompts" / "vulnerability_detection.txt"
DEFAULT_EXPECTED_PATH = BASE_DIR / "data" / "ground_truth_full.csv"
FALLBACK_EXPECTED_PATH = BASE_DIR / "data" / "ground_truth_subset.csv"
DEFAULT_DB_PATH = BASE_DIR / "results" / "llm_evaluations.sqlite3"
DEFAULT_CONSOLE_BASE_URL = "https://opencode.ai/inference/openai/v1"
DEFAULT_GO_BASE_URL = "https://opencode.ai/inference/go/openai/v1"
CODE_MARKER = "[INSERT_CODE_HERE]"
SCRIPT_VERSION = "2.0.0"

CWE_TO_CATEGORY = {
    22: "pathtraver",
    89: "sqli",
    643: "xpathi",
    611: "xxe",
    78: "cmdi",
    502: "deserialization",
    79: "xss",
    330: "weakrand",
    501: "trustbound",
    328: "hash",
    94: "codeinj",
    614: "securecookie",
    601: "redirect",
    90: "ldapi",
    327: "hash",
}
CATEGORY_TO_CWE = {
    "pathtraver": "CWE-22",
    "sqli": "CWE-89",
    "xpathi": "CWE-643",
    "xxe": "CWE-611",
    "cmdi": "CWE-78",
    "deserialization": "CWE-502",
    "xss": "CWE-79",
    "weakrand": "CWE-330",
    "trustbound": "CWE-501",
    "hash": "CWE-328",
    "codeinj": "CWE-94",
    "securecookie": "CWE-614",
    "redirect": "CWE-601",
    "ldapi": "CWE-90",
}
TARGET_CATEGORIES = set(CATEGORY_TO_CWE)
RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}
FENCE_RE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.IGNORECASE | re.DOTALL)
TRAILING_COMMA_RE = re.compile(r",\s*([}\]])")
INVALID_ESCAPE_RE = re.compile(r'\\(?!["\\/bfnrtu])')

SCHEMA = """
CREATE TABLE IF NOT EXISTS run_meta (
    run_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    model TEXT NOT NULL,
    base_url TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    prompt_name TEXT,
    temperature REAL,
    condition TEXT,
    input_spec TEXT,
    expected_csv TEXT,
    git_commit TEXT,
    script_version TEXT NOT NULL,
    arguments_json TEXT
);
CREATE TABLE IF NOT EXISTS prompts (
    prompt_hash TEXT PRIMARY KEY,
    prompt_name TEXT,
    prompt_text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    sample_path TEXT NOT NULL,
    sample_name TEXT NOT NULL,
    condition TEXT,
    code_sha256 TEXT NOT NULL,
    call_index INTEGER NOT NULL,
    phase TEXT NOT NULL,
    created_at TEXT NOT NULL,
    latency_ms INTEGER,
    http_status INTEGER,
    finish_reason TEXT,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    total_tokens INTEGER,
    response_text TEXT,
    reasoning_text TEXT,
    parsed_json TEXT,
    flagged TEXT,
    category_raw TEXT,
    category TEXT,
    cwe_raw TEXT,
    cwe TEXT,
    parse_ok INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    expected_vulnerable TEXT,
    expected_category TEXT,
    expected_cwe TEXT,
    in_target_scope INTEGER,
    UNIQUE(run_id, sample_path, call_index),
    FOREIGN KEY(run_id) REFERENCES run_meta(run_id)
);
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_flag(value):
    if isinstance(value, bool):
        return "Yes" if value else "No"
    text = str(value or "").strip().lower()
    if text in {"yes", "y", "true", "1", "vulnerable", "flagged"}:
        return "Yes"
    if text in {"no", "n", "false", "0", "not vulnerable", "none", "clean"}:
        return "No"
    return None


def normalize_cwe(value):
    text = str(value or "").strip()
    if not text or text.lower() in {"none", "n/a", "na", "null"}:
        return "None"
    match = re.search(r"(\d+)", text)
    return f"CWE-{int(match.group(1))}" if match else text


def category_from_cwe(cwe):
    match = re.search(r"(\d+)", cwe or "")
    return CWE_TO_CATEGORY.get(int(match.group(1))) if match else None


def load_expected(path):
    labels = {}
    with path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.reader(handle):
            if not row or not row[0].strip() or row[0].lstrip().startswith("#"):
                continue
            name = row[0].strip()
            category = (row[1].strip() if len(row) > 1 and row[1].strip() else "None")
            vulnerable = "Yes" if len(row) > 2 and row[2].strip().lower() in {"true", "1", "yes"} else "No"
            cwe = normalize_cwe(row[3] if len(row) > 3 else "None")
            labels[name] = {
                "vulnerable": vulnerable,
                "category": category,
                "cwe": cwe,
                "in_scope": 1 if category in TARGET_CATEGORIES else 0,
            }
    return labels


def load_json_dict(text):
    no_trailing = TRAILING_COMMA_RE.sub(r"\1", text)
    no_escapes = INVALID_ESCAPE_RE.sub("", text)
    no_both = INVALID_ESCAPE_RE.sub("", no_trailing)
    for candidate in (text, no_trailing, no_escapes, no_both):
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def extract_json_object(text):
    if not text:
        return None
    cleaned = text.strip().lstrip("\ufeff")
    match = FENCE_RE.match(cleaned)
    if match:
        cleaned = match.group(1).strip()
    parsed = load_json_dict(cleaned)
    if parsed is not None:
        return parsed
    start = cleaned.find("{")
    while start != -1:
        end = cleaned.rfind("}")
        while end > start:
            parsed = load_json_dict(cleaned[start : end + 1])
            if parsed is not None:
                return parsed
            end = cleaned.rfind("}", start, end)
        start = cleaned.find("{", start + 1)
    return None


def parse_result(text):
    obj = extract_json_object(text)
    if obj is None:
        return {"parse_ok": 0, "error": "response is not a valid JSON object"}
    flag = normalize_flag(obj.get("vulnerable", obj.get("flagged")))
    if flag is None:
        return {
            "parse_ok": 0,
            "parsed_json": json.dumps(obj, ensure_ascii=False),
            "error": "JSON object has no valid 'vulnerable' or 'flagged' value",
        }
    category_raw = str(obj.get("category")).strip() if obj.get("category") is not None else "None"
    cwe_raw = str(obj.get("cwe")).strip() if obj.get("cwe") is not None else "None"
    cwe = normalize_cwe(cwe_raw)
    if flag == "Yes":
        category = category_from_cwe(cwe)
        if category is None:
            category = category_raw if category_raw in TARGET_CATEGORIES else "None"
            if cwe == "None":
                cwe = CATEGORY_TO_CWE.get(category, "None")
    else:
        category = "None"
        cwe = "None"
    return {
        "parse_ok": 1,
        "parsed_json": json.dumps(obj, ensure_ascii=False),
        "flagged": flag,
        "category_raw": category_raw,
        "category": category,
        "cwe_raw": cwe_raw,
        "cwe": cwe,
    }


def resolve_model(raw_model, explicit_base_url):
    raw = raw_model.strip()
    if raw.startswith("opencode-go/"):
        base = explicit_base_url or DEFAULT_GO_BASE_URL
        model = raw[len("opencode-go/"):]
    elif raw.startswith("opencode/"):
        base = explicit_base_url or DEFAULT_CONSOLE_BASE_URL
        model = raw[len("opencode/"):]
    else:
        base = explicit_base_url or DEFAULT_CONSOLE_BASE_URL
        model = raw
    base = base.rstrip("/")
    if base.endswith("/chat/completions"):
        base = base[: -len("/chat/completions")].rstrip("/")
    return model, base


def resolve_api_key(args):
    key = args.api_key
    if not key and args.api_key_file:
        key = Path(args.api_key_file).expanduser().read_text(encoding="utf-8").strip()
    if not key:
        key = os.environ.get("OPENCODE_API_KEY", "").strip()
    if not key and sys.stdin.isatty():
        key = getpass.getpass("OpenCode API key: ").strip()
    if not key:
        raise SystemExit("No API key found. Set OPENCODE_API_KEY or use --api-key-file.")
    return key


def infer_condition(path):
    parent = path.parent.name.lower()
    if "comment" in parent:
        return "comments_removed"
    if "obfuscat" in parent:
        return "obfuscated_v2"
    return "original"


def expand_inputs(spec):
    path = Path(spec).expanduser()
    if path.is_file():
        return [path]
    if path.is_dir():
        files = sorted(path.glob("*.py"))
        if files:
            return files
    raise SystemExit(f"No input Python files found: {spec}")


def build_messages(prompt_text, code):
    if CODE_MARKER in prompt_text:
        prompt = prompt_text.replace(CODE_MARKER, code)
    else:
        prompt = f"{prompt_text}\n\nCode to analyze:\n\n{code}"
    return [
        {"role": "system", "content": prompt},
        {"role": "user", "content": "Return only the JSON object matching the schema."},
    ]


def post_json(url, headers, payload, timeout):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
            return response.status, body, {k.lower(): v for k, v in response.headers.items()}, None
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        headers_out = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        message = ""
        try:
            payload_out = json.loads(body)
            error = payload_out.get("error", {}) if isinstance(payload_out, dict) else {}
            message = error.get("message", "") if isinstance(error, dict) else str(error)
        except json.JSONDecodeError:
            message = body.strip()[:500]
        return exc.code, body, headers_out, f"HTTP {exc.code}: {message}".rstrip(": ")
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        return None, "", {}, f"{type(exc).__name__}: {exc}"


def extract_message(data):
    choices = data.get("choices") if isinstance(data, dict) else None
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return None, None, None
    choice = choices[0]
    message = choice.get("message") if isinstance(choice.get("message"), dict) else {}
    content = message.get("content")
    text = content if isinstance(content, str) else None
    reasoning = message.get("reasoning_content") or message.get("reasoning") or message.get("reasoning_text")
    if not isinstance(reasoning, str):
        reasoning = None
    if not text and reasoning:
        text = reasoning
    finish = choice.get("finish_reason") if isinstance(choice.get("finish_reason"), str) else None
    return text, reasoning, finish


def token_value(usage, *keys):
    for key in keys:
        value = usage.get(key)
        if isinstance(value, (int, float)):
            return int(value)
    return None


def call_chat(args, model, base_url, api_key, messages, phase, start_index):
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "JU-ResearchMethods-SAST-Eval/2.0",
    }
    payload = {"model": model, "messages": messages, "stream": False}
    if args.temperature is not None:
        payload["temperature"] = args.temperature
    if args.max_tokens is not None:
        payload["max_tokens"] = args.max_tokens

    attempts = []
    call_index = start_index
    for retry in range(args.max_retries + 1):
        started = time.monotonic()
        status, body, response_headers, error = post_json(
            base_url + "/chat/completions", headers, payload, args.timeout
        )
        attempt = {
            "call_index": call_index,
            "phase": phase,
            "created_at": now_iso(),
            "latency_ms": int((time.monotonic() - started) * 1000),
            "http_status": status,
            "response_text": None,
            "reasoning_text": None,
            "finish_reason": None,
            "prompt_tokens": None,
            "completion_tokens": None,
            "total_tokens": None,
            "parse_ok": 0,
            "error": error,
        }
        if status == 200 and body:
            try:
                data = json.loads(body)
            except json.JSONDecodeError as exc:
                attempt["error"] = f"Invalid JSON response: {exc}"
            else:
                text, reasoning, finish = extract_message(data)
                attempt["response_text"] = text
                attempt["reasoning_text"] = reasoning
                attempt["finish_reason"] = finish
                usage = data.get("usage") if isinstance(data, dict) else None
                if isinstance(usage, dict):
                    attempt["prompt_tokens"] = token_value(usage, "prompt_tokens", "input_tokens")
                    attempt["completion_tokens"] = token_value(usage, "completion_tokens", "output_tokens")
                    attempt["total_tokens"] = token_value(usage, "total_tokens")
                    if attempt["total_tokens"] is None and (
                        attempt["prompt_tokens"] is not None or attempt["completion_tokens"] is not None
                    ):
                        attempt["total_tokens"] = (attempt["prompt_tokens"] or 0) + (attempt["completion_tokens"] or 0)
                if not text:
                    attempt["error"] = "Response contained no assistant text"
                elif isinstance(data, dict) and data.get("error"):
                    attempt["error"] = str(data["error"])
        elif status == 200:
            attempt["error"] = "Empty HTTP response"

        parsed = parse_result(attempt["response_text"])
        attempt.update({k: v for k, v in parsed.items() if k != "error"})
        if parsed.get("parse_ok"):
            attempt["error"] = None
        elif not attempt["error"]:
            attempt["error"] = parsed.get("error")
        attempts.append(attempt)
        call_index += 1

        if status in RETRYABLE_STATUS or status is None:
            if retry < args.max_retries:
                delay = min(60.0, 2.0 ** retry)
                try:
                    delay = max(delay, min(120.0, float(response_headers.get("retry-after", ""))))
                except ValueError:
                    pass
                time.sleep(delay)
                continue
        break
    return attempts


def process_job(args, job, model, base_url, api_key, prompt_text):
    code = job["path"].read_text(encoding="utf-8")
    messages = build_messages(prompt_text, code)
    return call_chat(args, model, base_url, api_key, messages, "initial", 1)


def open_db(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def insert_attempt(connection, run_id, job, attempt):
    expected = job["expected"]
    connection.execute(
        """
        INSERT INTO attempts(
            run_id, sample_path, sample_name, condition, code_sha256,
            call_index, phase, created_at, latency_ms, http_status,
            finish_reason, prompt_tokens, completion_tokens, total_tokens,
            response_text, reasoning_text, parsed_json, flagged,
            category_raw, category, cwe_raw, cwe, parse_ok, error,
            expected_vulnerable, expected_category, expected_cwe, in_target_scope
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id, job["display"], job["name"], job["condition"], job["sha256"],
            attempt["call_index"], attempt["phase"], attempt["created_at"],
            attempt["latency_ms"], attempt["http_status"], attempt["finish_reason"],
            attempt["prompt_tokens"], attempt["completion_tokens"], attempt["total_tokens"],
            attempt["response_text"], attempt["reasoning_text"], attempt.get("parsed_json"),
            attempt.get("flagged"), attempt.get("category_raw"), attempt.get("category"),
            attempt.get("cwe_raw"), attempt.get("cwe"), attempt["parse_ok"], attempt["error"],
            expected["vulnerable"] if expected else None,
            expected["category"] if expected else None,
            expected["cwe"] if expected else None,
            expected["in_scope"] if expected else None,
        ),
    )


def export_csv(connection, run_id, path):
    rows = connection.execute(
        """
        SELECT a.*, r.model, r.prompt_hash,
            (SELECT COUNT(*) FROM attempts b WHERE b.run_id = a.run_id AND b.sample_path = a.sample_path) AS call_count,
            (SELECT COALESCE(SUM(b.total_tokens), 0) FROM attempts b WHERE b.run_id = a.run_id AND b.sample_path = a.sample_path) AS total_tokens_all
        FROM attempts a
        JOIN run_meta r ON r.run_id = a.run_id
        JOIN (
            SELECT sample_path, MAX(call_index) AS max_index
            FROM attempts WHERE run_id = ? GROUP BY sample_path
        ) latest ON latest.sample_path = a.sample_path AND latest.max_index = a.call_index
        WHERE a.run_id = ?
        ORDER BY a.sample_name
        """,
        (run_id, run_id),
    )
    columns = [description[0] for description in rows.description]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row[column] for column in columns])
    print(f"CSV: {path}")


def run(args):
    model, base_url = resolve_model(args.model, args.base_url)
    expected_path = Path(args.expected_csv).expanduser() if args.expected_csv else DEFAULT_EXPECTED_PATH
    if not expected_path.is_file():
        expected_path = FALLBACK_EXPECTED_PATH
    labels = load_expected(expected_path) if expected_path.is_file() else {}
    prompt_text = args.prompt_file.expanduser().read_text(encoding="utf-8")
    prompt_hash = sha256_text(prompt_text)
    prompt_name = args.prompt_file.stem
    files = expand_inputs(args.input)
    try:
        display = str(Path.cwd().resolve())
        jobs = []
        for path in files:
            try:
                shown = str(path.resolve().relative_to(Path(display)))
            except ValueError:
                shown = str(path.resolve())
            code = path.read_text(encoding="utf-8")
            jobs.append({
                "path": path,
                "display": shown,
                "name": path.stem,
                "condition": args.condition or infer_condition(path),
                "sha256": sha256_text(code),
                "expected": labels.get(path.stem),
            })
    except (OSError, UnicodeError) as exc:
        raise SystemExit(f"Could not read input files: {exc}")

    if args.dry_run:
        print("Dry run only; no API calls will be made.")
        print(f"Model: {model}")
        print(f"Endpoint: {base_url}/chat/completions")
        print(f"Prompt: {prompt_name} (sha256 {prompt_hash[:16]})")
        print(f"Samples: {len(jobs)}")
        print(build_messages(prompt_text, jobs[0]["path"].read_text(encoding="utf-8"))[0]["content"][:500] if jobs else "")
        return 0

    api_key = resolve_api_key(args)
    run_id = args.run_id or datetime.now().strftime("%Y%m%d-%H%M%S")
    connection = open_db(args.db)
    if connection.execute("SELECT 1 FROM run_meta WHERE run_id = ?", (run_id,)).fetchone():
        raise SystemExit(f"Run ID {run_id!r} already exists in {args.db}")
    connection.execute(
        """
        INSERT INTO run_meta(
            run_id, started_at, model, base_url, prompt_hash, prompt_name,
            temperature, condition, input_spec, expected_csv, git_commit,
            script_version, arguments_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id, now_iso(), model, base_url, prompt_hash, prompt_name,
            args.temperature, args.condition or "auto", str(args.input),
            str(expected_path) if expected_path else None, None, SCRIPT_VERSION,
            json.dumps({k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items() if k != "api_key"}, default=str, sort_keys=True),
        ),
    )
    connection.execute(
        "INSERT OR IGNORE INTO prompts(prompt_hash, prompt_name, prompt_text, created_at) VALUES (?, ?, ?, ?)",
        (prompt_hash, prompt_name, prompt_text, now_iso()),
    )
    connection.commit()

    if args.workers > 1:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            results = list(pool.map(lambda job: process_job(args, job, model, base_url, api_key, prompt_text), jobs))
    else:
        results = [process_job(args, job, model, base_url, api_key, prompt_text) for job in jobs]

    for job, attempts in zip(jobs, results):
        for attempt in attempts:
            insert_attempt(connection, run_id, job, attempt)
        connection.commit()

    parsed = sum(1 for attempts in results if attempts and attempts[-1]["parse_ok"])
    print(f"Run: {run_id}")
    print(f"Model: {model} | Samples: {len(jobs)} (parsed {parsed}, failed {len(jobs) - parsed})")
    csv_path = Path(args.csv).expanduser() if args.csv else BASE_DIR / "results" / f"{run_id}.csv"
    export_csv(connection, run_id, csv_path)
    connection.execute("UPDATE run_meta SET finished_at = ? WHERE run_id = ?", (now_iso(), run_id))
    connection.commit()
    connection.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description="Evaluate an LLM on Python benchmark samples.")
    parser.add_argument("-i", "--input", required=True)
    parser.add_argument("-m", "--model", required=True)
    parser.add_argument("--base-url")
    parser.add_argument("--api-key")
    parser.add_argument("--api-key-file")
    parser.add_argument("--prompt-file", type=Path, default=DEFAULT_PROMPT_PATH)
    parser.add_argument("--expected-csv")
    parser.add_argument("--condition")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    parser.add_argument("--csv")
    parser.add_argument("--run-id")
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--max-tokens", type=int)
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--max-retries", type=int, default=4)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
