"""Heuristic SQL-injection detection for payloads and web access logs.

Deterministic regex rules; text is only analysed, never executed or sent anywhere.
"""

import re
import unicodedata
from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

METHOD = "heuristic_sqli_scan"
INTERPRETATION = (
    "Heuristic detection highlights request patterns that resemble SQL injection attempts. "
    "It cannot show that an attempt succeeded (an HTTP 200 does not mean the attack worked), "
    "and it can miss obfuscated or unusual payloads. Findings are for analyst review."
)
MAX_FIELD_CHARS = 10_000
MAX_LINE_CHARS = 8192
MAX_FINDINGS = 500
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}
TOOL_AGENTS = re.compile(r"sqlmap|havij|sqlninja|jsql", re.I)

RULES = [
    ("union_select", "high", r"\bunion\s+(?:all\s+|distinct\s+)?select\b"),
    ("boolean_tautology", "high",
     r"(?:['\")]|\b\d+)\s*(?:or|and)\s+\(?['\"]?(\w+)['\"]?\)?\s*(?:=|like)\s*\(?['\"]?\1\b"),
    ("boolean_probe", "medium", r"(?:['\")]|\b\d+)\s*(?:or|and)\s+\(?\d+\)?\s*=\s*\(?\d+\b"),
    ("stacked_query", "high", r";\s*(?:drop|delete|insert|update|alter|create|truncate|exec(?:ute)?|select|shutdown)\b"),
    ("time_based", "high",
     r"\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\b"),
    ("dangerous_function", "high", r"\b(?:xp_cmdshell|load_file|extractvalue|updatexml)\b|\binto\s+(?:out|dump)file\b"),
    ("schema_enumeration", "medium",
     r"\b(?:information_schema|sqlite_master|pg_catalog|sysobjects|sys\.tables)\b|@@(?:version|datadir)\b"),
    ("column_count_probe", "medium", r"(?:['\"\d)])\s*(?:order|group)\s+by\s+\d{1,3}\b"),
    ("obfuscation", "low", r"\bchar\s*\(\s*\d+(?:\s*,\s*\d+)+\s*\)|\b0x[0-9a-f]{12,}\b"),
]
COMPILED = [(i, s, re.compile(p, re.I)) for i, s, p in RULES]
COMMENT_AFTER_QUOTE = re.compile(r"['\"]\s*\)?\s*(?:--|#|/\*)")


def normalize(text: str):
    """Return (decoded, normalized): URL-decoded up to 3 times; normalized also folds SQL comments."""
    text = text[:MAX_FIELD_CHARS]
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    text = unicodedata.normalize("NFKC", text)
    text = "".join(" " if unicodedata.category(c) in ("Cc", "Cf") else c for c in text).lower()
    folded = re.sub(r"\s+", " ", re.sub(r"/\*!?\d*|\*/", " ", text)).strip()
    return text, folded


def _snippet(text: str, start: int, end: int) -> str:
    return text[max(0, start - 15):end + 25][:120]


def analyze_payload(value: object, user_agent: str | None = None) -> dict:
    """Analyse one request string. Never raises; bad input returns status 'invalid_input'."""
    if not isinstance(value, str):
        return {"status": "invalid_input", "reason": "Value must be a string.", "method": METHOD}
    decoded, folded = normalize(value)
    found: dict[str, dict] = {}
    for indicator, severity, pattern in COMPILED:
        match = pattern.search(folded)
        if match:
            found[indicator] = {"id": indicator, "severity": severity,
                                "snippet": _snippet(folded, match.start(), match.end())}
    if "boolean_tautology" in found:
        found.pop("boolean_probe", None)
    match = COMMENT_AFTER_QUOTE.search(decoded)
    if match:
        found["quote_then_comment"] = {"id": "quote_then_comment", "severity": "medium",
                                       "snippet": _snippet(decoded, match.start(), match.end())}
    if user_agent and TOOL_AGENTS.search(user_agent[:300]):
        found["scanner_user_agent"] = {"id": "scanner_user_agent", "severity": "medium",
                                       "snippet": user_agent[:80]}
    indicators = sorted(found.values(), key=lambda x: (-SEVERITY_RANK[x["severity"]], x["id"]))
    worst = indicators[0]["severity"] if indicators else "none"
    return {"status": "completed", "method": METHOD, "flagged": bool(indicators),
            "severity": worst, "indicators": indicators, "interpretation": INTERPRETATION}


_LOG = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<target>[^"]*?)(?: HTTP/[\d.]+)?" '
    r'(?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?')


def parse_log_line(line: object) -> dict | None:
    """Parse one Apache/Nginx combined-format line, or return None."""
    if not isinstance(line, str) or len(line) > MAX_LINE_CHARS:
        return None
    match = _LOG.match(line.strip())
    if not match:
        return None
    try:
        when = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    return {"ip": match["ip"][:45], "timestamp": when, "method": match["method"],
            "target": match["target"], "status": int(match["status"]), "user_agent": match["ua"] or ""}


def _clean(text: str, limit: int = 200) -> str:
    return "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))[:limit]


def analyze_log(lines: object, threshold: int = 5, window_seconds: int = 60) -> dict:
    """Analyse access-log lines and group findings by source IP."""
    if not isinstance(lines, list):
        return {"status": "invalid_input", "reason": "Lines must be a list.", "method": METHOD,
                "findings": [], "sources": []}
    findings, requests, skipped = [], 0, 0
    by_ip: dict[str, list] = defaultdict(list)
    for number, line in enumerate(lines, start=1):
        entry = parse_log_line(line)
        if entry is None:
            skipped += 1
            continue
        requests += 1
        result = analyze_payload(entry["target"], entry["user_agent"])
        if not result["flagged"]:
            continue
        finding = {
            "line_number": number, "ip": entry["ip"], "timestamp": entry["timestamp"].isoformat(),
            "method": entry["method"], "target": _clean(entry["target"]), "status": entry["status"],
            "severity": result["severity"], "indicators": [i["id"] for i in result["indicators"]],
            "snippet": _clean(result["indicators"][0]["snippet"], 120),
        }
        by_ip[entry["ip"]].append((entry["timestamp"], finding))
        if len(findings) < MAX_FINDINGS:
            findings.append(finding)

    window, sources = timedelta(seconds=window_seconds), []
    for ip, items in by_ip.items():
        times = sorted(t for t, _ in items)
        burst, left = False, 0
        for right, moment in enumerate(times):
            while moment - times[left] > window:
                left += 1
            burst = burst or right - left + 1 >= threshold
        severities = [f["severity"] for _, f in items]
        agents = [f for _, f in items if "scanner_user_agent" in f["indicators"]]
        sources.append({
            "ip": ip, "flagged_requests": len(items),
            "worst_severity": max(severities, key=SEVERITY_RANK.get),
            "indicators": sorted({i for _, f in items for i in f["indicators"]}),
            "automated_scanning_suspected": burst or bool(agents),
        })
    sources.sort(key=lambda s: (-SEVERITY_RANK[s["worst_severity"]], -s["flagged_requests"], s["ip"]))
    return {
        "status": "completed", "method": METHOD,
        "parameters": {"threshold": threshold, "window_seconds": window_seconds},
        "summary": {"requests": requests, "skipped_lines": skipped,
                    "flagged_requests": sum(len(v) for v in by_ip.values()), "flagged_ips": len(by_ip)},
        "finding_count": len(findings), "findings": findings, "sources": sources,
        "interpretation": INTERPRETATION,
    }
