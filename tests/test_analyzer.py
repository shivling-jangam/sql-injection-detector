from pathlib import Path

import pytest

from app.analyzer import MAX_FIELD_CHARS, analyze_log, analyze_payload, parse_log_line

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "access.log"


def ids(value, agent=None):
    return {i["id"] for i in analyze_payload(value, agent)["indicators"]}


@pytest.mark.parametrize("payload, indicator", [
    ("1 UNION SELECT username,password FROM users", "union_select"),
    ("1' UnIoN   aLl SeLeCt NULL--", "union_select"),
    ("1 UNION/**/SELECT 1,2", "union_select"),
    ("1%27%20UNION%20SELECT%201", "union_select"),
    ("1%2527%2520UNION%2520SELECT%25201", "union_select"),
    ("admin' OR '1'='1", "boolean_tautology"),
    ("1 OR 1=1", "boolean_tautology"),
    ("x' or 'a'='a", "boolean_tautology"),
    ("1) or (1=1", "boolean_tautology"),
    ("5 AND 1=2", "boolean_probe"),
    ("1; DROP TABLE users", "stacked_query"),
    ("1'; DELETE FROM users--", "stacked_query"),
    ("1' AND SLEEP(5)", "time_based"),
    ("1; WAITFOR DELAY '0:0:5'", "time_based"),
    ("1' AND pg_sleep(3)--", "time_based"),
    ("1 AND extractvalue(1,concat(0x7e,1))", "dangerous_function"),
    ("1; exec xp_cmdshell 'dir'", "dangerous_function"),
    ("1 UNION SELECT 1 INTO OUTFILE '/tmp/x'", "dangerous_function"),
    ("1 and (select count(*) from information_schema.tables)>0", "schema_enumeration"),
    ("1 and @@version like '5%'", "schema_enumeration"),
    ("1' ORDER BY 7-- -", "column_count_probe"),
    ("1 GROUP BY 3", "column_count_probe"),
    ("admin'--", "quote_then_comment"),
    ("admin'#", "quote_then_comment"),
    ("1 and char(65,66,67)=x", "obfuscation"),
    ("\uff35\uff2e\uff29\uff2f\uff2e SELECT 1", "union_select"),
])
def test_attack_pattern_detected(payload, indicator):
    assert indicator in ids(payload)


@pytest.mark.parametrize("text", [
    "", "hello world", "O'Brien", "it's a nice day", "union station", "select a seat",
    "drop the bass", "sort by price", "order by price", "rock and roll", "tom or jerry",
    "price=5&qty=2", "a--b", "email=o'neil@example.com", "SELECT is a SQL keyword",
    "My username is union and I like to select items", "page=1&limit=50", "q=C#", "日本語のテキスト",
])
def test_ordinary_text_not_flagged(text):
    assert analyze_payload(text)["flagged"] is False


def test_severity_and_ordering():
    result = analyze_payload("1' ORDER BY 3-- -")
    assert result["severity"] == "medium"
    result = analyze_payload("1 UNION SELECT 1; DROP TABLE a")
    assert result["severity"] == "high" and result["indicators"][0]["severity"] == "high"


def test_tautology_suppresses_duplicate_probe():
    assert ids("1 OR 1=1") >= {"boolean_tautology"} and "boolean_probe" not in ids("1 OR 1=1")


def test_scanner_user_agent_flags_benign_request():
    assert ids("page=1", "sqlmap/1.7.2#stable") == {"scanner_user_agent"}


def test_snippet_is_short_and_output_json_safe():
    result = analyze_payload("1 UNION SELECT " + "a," * 500)
    assert all(len(i["snippet"]) <= 120 for i in result["indicators"])
    assert "cannot show" in result["interpretation"]


@pytest.mark.parametrize("bad", [None, 5, [], {}, b"x"])
def test_invalid_input_never_raises(bad):
    assert analyze_payload(bad)["status"] == "invalid_input"


def test_very_long_input_is_bounded():
    text = ("a " * MAX_FIELD_CHARS) + " UNION SELECT 1"
    assert analyze_payload(text)["flagged"] is False
    assert analyze_payload("1 UNION SELECT 1" + "A" * 100_000)["flagged"] is True


def test_parse_log_line_and_bad_lines():
    line = '203.0.113.1 - - [20/Dec/2026:09:00:00 +0000] "GET /a?id=1 HTTP/1.1" 200 12 "-" "UA/1.0"'
    entry = parse_log_line(line)
    assert (entry["ip"], entry["method"], entry["target"], entry["status"], entry["user_agent"]) == (
        "203.0.113.1", "GET", "/a?id=1", 200, "UA/1.0")
    assert parse_log_line('1.2.3.4 - - [20/Dec/2026:09:00:00 +0000] "GET /x HTTP/1.1" 200 1')["user_agent"] == ""
    for bad in [None, 5, "", "garbage", "x" * 9000,
                '1.2.3.4 - - [99/Foo/2026:09:00:00 +0000] "GET /x HTTP/1.1" 200 1']:
        assert parse_log_line(bad) is None


def test_log_counts_skipped_and_invalid_input():
    report = analyze_log(["junk", None, 7])
    assert report["summary"]["skipped_lines"] == 3 and report["findings"] == []
    assert analyze_log("text")["status"] == "invalid_input"
    assert analyze_log([])["finding_count"] == 0


def line(second, ip, target, agent="UA"):
    return (f'{ip} - - [20/Dec/2026:09:00:{second:02d} +0000] "GET {target} HTTP/1.1" 200 1 "-" "{agent}"')


def test_burst_detection_and_threshold():
    attack = [line(i, "203.0.113.9", "/p?id=1%20OR%201=1") for i in range(5)]
    assert analyze_log(attack)["sources"][0]["automated_scanning_suspected"] is True
    assert analyze_log(attack[:4])["sources"][0]["automated_scanning_suspected"] is False
    slow = [f'203.0.113.9 - - [20/Dec/2026:09:{i:02d}:00 +0000] "GET /p?id=1%20OR%201=1 HTTP/1.1" 200 1' for i in range(5)]
    assert analyze_log(slow)["sources"][0]["automated_scanning_suspected"] is False


def test_findings_keep_source_line_and_status():
    report = analyze_log(["junk", line(1, "198.51.100.1", "/q?x=1'%20UNION%20SELECT%201")])
    finding = report["findings"][0]
    assert (finding["line_number"], finding["ip"], finding["status"]) == (2, "198.51.100.1", 200)


def test_sample_log_expected_results():
    report = analyze_log(SAMPLE.read_text().splitlines())
    assert report["summary"] == {"requests": 21, "skipped_lines": 0, "flagged_requests": 13, "flagged_ips": 2}
    sources = {s["ip"]: s for s in report["sources"]}
    assert set(sources) == {"203.0.113.50", "198.51.100.23"}
    assert sources["203.0.113.50"]["automated_scanning_suspected"] is True
    assert sources["198.51.100.23"]["automated_scanning_suspected"] is False
    assert "192.0.2.10" not in sources
