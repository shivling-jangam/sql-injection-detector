from app import db
from app.analyzer import analyze_log

LINE = '203.0.113.9 - - [20/Dec/2026:09:00:0{n} +0000] "GET /p?id=1%20UNION%20SELECT%201 HTTP/1.1" 200 1'


def report():
    return analyze_log([LINE.format(n=i) for i in range(3)])


def test_roundtrip_and_aggregation():
    first, second = db.save_run(report(), "a.log"), db.save_run(report(), "b.log")
    assert (first, second) == (1, 2)
    assert db.get_run(1)["report"]["finding_count"] == 3 and db.get_run(9) is None
    assert db.top_sources() == [{"ip": "203.0.113.9", "findings": 6, "runs": 2, "worst_severity": "high"}]
    assert [r["id"] for r in db.list_runs(1)] == [2]


def test_empty_state_and_sql_text_in_filename():
    assert db.list_runs() == [] and db.top_sources() == []
    db.save_run(report(), "x'); DROP TABLE runs;--")
    assert len(db.list_runs()) == 1
