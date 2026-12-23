# SQL Injection Detector

[![SQL Injection Detector CI](https://github.com/shivling-jangam/sql-injection-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/shivling-jangam/sql-injection-detector/actions/workflows/ci.yml)

A defensive SOC portfolio project. It flags SQL injection patterns in individual request values and in Apache/Nginx access logs, groups findings by source IP, stores runs in SQLite, and shows them in a Streamlit dashboard. It is rule-based and deterministic. **Inputs are analysed as text only: nothing is executed, sent to a database, or forwarded.** Sample data is synthetic.

## Architecture
```text
payload / access log -> decode + normalise -> regex rules -> findings per request
                                                          -> sources per IP (burst, scanner user agent)
FastAPI (/analyze/*) -> SQLite     Streamlit dashboard -> SQLite
```

## Setup (macOS)
```bash
brew install python@3.12
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -q
```

## Run
```bash
python -m app.cli --log sample_data/access.log
python -m app.cli --payload "1' UNION SELECT username,password FROM users-- -"
uvicorn app.api:app --reload                    # API, docs at /docs
python -m streamlit run dashboard/app.py        # dashboard
```

## API
| Method | Path | Purpose |
|---|---|---|
| GET | /health | Liveness check |
| POST | /analyze/payload | `{"value": "..."}` check one string (not stored) |
| POST | /analyze/log | Upload an access log (multipart `file`); params `threshold`, `window_seconds`, `save` |
| GET | /runs, /runs/{id} | Stored runs |
| GET | /top-sources | IPs ranked by number of findings |

```bash
curl -s -X POST http://127.0.0.1:8000/analyze/payload -H 'Content-Type: application/json' \
  -d '{"value":"1 OR 1=1"}' | python -m json.tool
curl -s -X POST "http://127.0.0.1:8000/analyze/log" -F "file=@sample_data/access.log" | python -m json.tool
```

## Detection rules
Input is URL-decoded up to three times, Unicode-normalised, lower-cased, and SQL comments such as
`/**/` are folded to spaces before matching.

| Indicator | Severity | Looks for |
|---|---|---|
| union_select | high | `UNION [ALL] SELECT` |
| boolean_tautology | high | `' OR '1'='1`, `1 OR 1=1` |
| stacked_query | high | `; DROP/DELETE/INSERT/UPDATE/EXEC ...` |
| time_based | high | `SLEEP(n)`, `pg_sleep`, `BENCHMARK`, `WAITFOR DELAY` |
| dangerous_function | high | `xp_cmdshell`, `load_file`, `extractvalue`, `INTO OUTFILE` |
| schema_enumeration | medium | `information_schema`, `sqlite_master`, `@@version` |
| column_count_probe | medium | `' ORDER BY 5` |
| boolean_probe | medium | `AND 1=2` style tests |
| quote_then_comment | medium | `admin'--` |
| scanner_user_agent | medium | sqlmap, havij and similar tools |
| obfuscation | low | `CHAR(65,66)`, long hex literals |

A source IP is marked `automated_scanning_suspected` with 5 or more flagged requests in 60 seconds
(adjustable) or a scanner user agent. A lone apostrophe or ordinary words such as "union" or
"select" are deliberately not flagged.

## Limitations
- Regex rules miss novel, heavily obfuscated or encoded payloads and can flag harmless text that resembles an attack.
- Access logs hold only the URL, not POST bodies, headers or cookies, so attacks there are invisible.
- A finding does not show an attack worked; the HTTP status is shown only as context.
- Only Apache/Nginx combined-style logs are parsed.
- This is a detector, not a defence. Use parameterised queries in your applications.
- Rules and thresholds are heuristic and not measured on real traffic, so no accuracy figures are claimed.
- No authentication; run locally. Verified on Linux with Python 3.12, not yet on macOS.

## Future improvements
POST-body and header scanning, a labelled payload corpus to measure precision and recall, GeoIP enrichment, IIS and JSON log formats.

## Deploy the dashboard (optional)
Push to GitHub and create a Streamlit Community Cloud app with main file `dashboard/app.py`.


## 🚀 Live Dashboard

[Open SQL Injection Detector Dashboard](https://sql-injection-detector-9rnu6cknpv3veuw7cnelr7.streamlit.app)

## 📸 Dashboard Screenshots

### Dashboard Overview
![Dashboard Overview](screenshots/dashboard-overview.png)

### SQL Injection Analysis
![SQL Injection Analysis](screenshots/sql-injection-analysis.png) 


## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
