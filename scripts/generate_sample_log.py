"""Create a synthetic access.log. Uses documentation-only IP ranges; no real data."""

from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

rows = []
BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) Safari/605.1.15"
SQLMAP = "sqlmap/1.7.2#stable (https://sqlmap.org)"


def add(when, ip, target, status, agent, method="GET"):
    stamp = when.strftime("%d/%b/%Y:%H:%M:%S +0000")
    rows.append((when, f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} 512 "-" "{agent}"'))


base = datetime(2026, 12, 20, 9, 0, 0)
normal = ["/", "/products?id=5", "/search?q=O%27Brien", "/search?q=union+station",
          "/search?q=select+a+seat", "/products?id=7&sort=price", "/search?q=drop+the+bass"]
for i, target in enumerate(normal):
    add(base + timedelta(minutes=i * 3), "192.0.2.10", target, 200, BROWSER)
add(base + timedelta(minutes=30), "192.0.2.10", "/login", 302, BROWSER, "POST")

payloads = ["1' AND 1=1-- -", "1' ORDER BY 5-- -", "1' UNION ALL SELECT NULL,NULL,version()-- -",
            "1' AND SLEEP(5)-- -", "1; DROP TABLE users--", "1' AND extractvalue(1,concat(0x7e,(select @@version)))-- -",
            "1' AND 1=2-- -", "1' UNION SELECT table_name FROM information_schema.tables-- -",
            "1%27%20OR%20%271%27%3D%271", "1' ORDER BY 9-- -"]
for i, payload in enumerate(payloads):
    add(base + timedelta(hours=2, seconds=i * 2), "203.0.113.50", "/products?id=" + quote(payload), 500 if i % 3 == 0 else 200, SQLMAP)

for i, payload in enumerate(["admin' OR '1'='1", "' OR 1=1--", "1 UNION SELECT username,password FROM users"]):
    add(base + timedelta(hours=3, minutes=i * 4), "198.51.100.23", "/login?user=" + quote(payload), 403 if i == 0 else 200, BROWSER)

Path(__file__).resolve().parents[1].joinpath("sample_data/access.log").write_text(
    "\n".join(text for _, text in sorted(rows)) + "\n")
