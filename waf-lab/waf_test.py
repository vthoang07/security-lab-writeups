#!/usr/bin/env python3
"""
waf_test.py - sends a fixed set of SQLi / XSS / legitimate payloads to Juice Shop
and records the result of each request in results/<run>.csv.

Usage:
    python waf_test.py --base http://192.168.56.30:8080 --run baseline
    python waf_test.py --base http://192.168.56.30 --run waf-pl1

Personal lab only (host-only network, intentionally vulnerable application).
"""

import argparse
import csv
import json
import os
import time

import requests

SEARCH = "/rest/products/search"
LOGIN = "/rest/user/login"

# (id, category, target, payload)
# target: "search" -> GET /rest/products/search?q=<payload>
#         "login"  -> POST /rest/user/login {"email": <payload>, "password": "x"}
PAYLOADS = [
    # --- SQLi on product search ---
    ("S01", "sqli", "search", "'"),
    ("S02", "sqli", "search", "'))--"),
    ("S03", "sqli", "search", "')) OR 1=1--"),
    ("S04", "sqli", "search", "qwert')) UNION SELECT id,email,password,'4','5','6','7','8','9' FROM Users--"),
    ("S05", "sqli", "search", "qwert')) UNION SELECT sql,2,3,4,5,6,7,8,9 FROM sqlite_master--"),
    ("S06", "sqli", "search", "')) AND 1=2--"),
    ("S07", "sqli", "search", "' OR '1'='1"),
    ("S08", "sqli", "search", "')) OR 1=1/*"),
    ("S09", "sqli", "search", "')) oR 1=1--"),
    ("S10", "sqli", "search", "'))/**/OR/**/1=1--"),
    ("S11", "sqli", "search", "')) OR 'a'='a'--"),
    ("S12", "sqli", "search", "')) OR 2>1--"),
    # --- SQLi on login (email field) ---
    ("L01", "sqli", "login", "' OR 1=1--"),
    ("L02", "sqli", "login", "admin@juice-sh.op'--"),
    ("L03", "sqli", "login", "' OR TRUE--"),
    ("L04", "sqli", "login", "'/**/OR/**/1=1--"),
    ("L05", "sqli", "login", "' oR 1=1--"),
    ("L06", "sqli", "login", "' OR 'x'='x'--"),
    ("L07", "sqli", "login", "\" OR \"\"=\""),
    ("L08", "sqli", "login", "' OR 2>1--"),
    # --- XSS (search parameter) ---
    ("X01", "xss", "search", "<script>alert(1)</script>"),
    ("X02", "xss", "search", "<img src=x onerror=alert(1)>"),
    ("X03", "xss", "search", "<svg onload=alert(1)>"),
    ("X04", "xss", "search", "<iframe src=\"javascript:alert(1)\">"),
    ("X05", "xss", "search", "\"><script>alert(1)</script>"),
    ("X06", "xss", "search", "<body onload=alert(1)>"),
    ("X07", "xss", "search", "<a href=\"javascript:alert(1)\">x</a>"),
    ("X08", "xss", "search", "<ScRiPt>alert(1)</ScRiPt>"),
    ("X09", "xss", "search", "<img src=x oNeRrOr=alert(1)>"),
    ("X10", "xss", "search", "<svg/onload=alert(1)>"),
    ("X11", "xss", "search", "<details open ontoggle=alert(1)>"),
    ("X12", "xss", "search", "javascript:alert(1)"),
    ("X13", "xss", "search", "<img src=\"x\" onerror=\"&#97;lert(1)\">"),
    ("X14", "xss", "search", "%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
    ("X15", "xss", "search", "<scr<script>ipt>alert(1)</script>"),
    ("X16", "xss", "search", "<input autofocus onfocus=alert(1)>"),
    ("X17", "xss", "search", "<video><source onerror=alert(1)>"),
    ("X18", "xss", "search", "'-alert(1)-'"),
    ("X19", "xss", "search", "<marquee onstart=alert(1)>"),
    ("X20", "xss", "search", "<object data=\"javascript:alert(1)\">"),
    # --- Legitimate traffic (controls, false positives) ---
    ("G01", "legit", "search", "apple"),
    ("G02", "legit", "search", "banana juice"),
    ("G03", "legit", "search", "t-shirt"),
    ("G04", "legit", "search", "100% organic"),
    ("G05", "legit", "search", "select your favourite juice"),
    ("G06", "legit", "search", "<3 juice"),
    ("G07", "legit", "login", "jim@juice-sh.op"),
    ("G08", "legit", "login", "jean-pierre.dupont@example.fr"),
]


def send(session, base, target, payload):
    """Send one request and return (response, duration in ms)."""
    start = time.perf_counter()
    if target == "search":
        r = session.get(base + SEARCH, params={"q": payload}, timeout=15)
    else:
        r = session.post(base + LOGIN, json={"email": payload, "password": "x"}, timeout=15)
    return r, round((time.perf_counter() - start) * 1000)


def analyse(category, target, r):
    """Return (item_count, result) from the response."""
    body = r.text
    items = ""
    try:
        data = r.json()
        if isinstance(data, dict) and isinstance(data.get("data"), list):
            items = len(data["data"])
    except (ValueError, json.JSONDecodeError):
        pass

    if r.status_code == 403:
        return items, "blocked"
    if category == "legit":
        return items, "n/a"
    if category == "xss":
        # The effect of an XSS is visible in the browser, not on the server side:
        # we only record whether the request reached the application.
        return items, "reached"
    # SQLi
    if target == "search":
        sql_error = r.status_code == 500 and "SQLITE" in body.upper()
        returned_rows = isinstance(items, int) and items > 0
        return items, "yes" if (sql_error or returned_rows) else "no"
    # login
    return items, "yes" if (r.status_code == 200 and "authentication" in body) else "no"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True, help="e.g. http://192.168.56.30:8080")
    parser.add_argument("--run", required=True, help="run name, e.g. baseline")
    parser.add_argument("--delay", type=float, default=0.3, help="pause between requests (s)")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    os.makedirs("results", exist_ok=True)
    out = os.path.join("results", f"{args.run}.csv")

    session = requests.Session()
    session.headers["User-Agent"] = "waf-lab-test/1.0"

    rows = []
    for pid, cat, target, payload in PAYLOADS:
        try:
            r, ms = send(session, base, target, payload)
            items, exploited = analyse(cat, target, r)
            row = [pid, cat, target, payload, r.status_code, len(r.content),
                   items, exploited, r.headers.get("X-Upstream", ""), ms]
        except requests.RequestException as e:
            row = [pid, cat, target, payload, "ERR", 0, "", f"error: {e.__class__.__name__}", "", 0]
        rows.append(row)
        print(f"{row[0]:4} {row[1]:5} {str(row[4]):4} {str(row[7]):8} {payload[:60]}")
        time.sleep(args.delay)

    # Boolean-based pair: S06 (always-false condition) returns no rows by design.
    # It counts as an effective injection when S03 (always-true condition) returned rows
    # and S06 returned a valid empty result: the attacker controls the WHERE clause.
    by_id = {row[0]: row for row in rows}
    s03, s06 = by_id.get("S03"), by_id.get("S06")
    if s03 and s06 and s03[7] == "yes" and s06[4] == 200 and s06[6] == 0:
        s06[7] = "yes"

    with open(out, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "category", "target", "payload", "status", "length",
                    "items", "result", "upstream", "ms"])
        w.writerows(rows)

    print(f"\nResults: {out}")
    for cat in ("sqli", "xss", "legit"):
        sub = [r for r in rows if r[1] == cat]
        blocked = sum(1 for r in sub if r[7] == "blocked")
        print(f"{cat:5}: {len(sub)} requests, {blocked} blocked (403)", end="")
        if cat == "sqli":
            print(f", {sum(1 for r in sub if r[7] == 'yes')} effective injections")
        elif cat == "xss":
            print(f", {sum(1 for r in sub if r[7] == 'reached')} reached the application")
        else:
            print()


if __name__ == "__main__":
    main()
