import json
import csv
from collections import defaultdict
from datetime import datetime
from statistics import median
from pathlib import Path
from starter.dnshunt import IST, registered_domain

BASE = Path(__file__).resolve().parent

with open(BASE / "network/known_services.csv", newline="") as f:
    known = {r["domain"].strip().lower() for r in csv.DictReader(f)}

records = []
with open(BASE / "clean_dns.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        r["ts"] = datetime.fromisoformat(r["ts"])
        r["domain"] = registered_domain(r["qname"])
        records.append(r)

# H1: >=100 queries, >=12 hours, median gap 240–360 sec,
# and >=60% of gaps within the fixed 270–330 sec window.
groups = defaultdict(list)
for r in records:
    if r["hostname"] and r["domain"]:
        groups[(r["hostname"], r["domain"])].append(r["ts"])

h1 = []
for (host, domain), times in groups.items():
    times.sort()
    if len(times) < 100 or times[-1] - times[0] < __import__("datetime").timedelta(hours=12):
        continue

    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
    med = median(gaps)
    ratio = sum(270 <= x <= 330 for x in gaps) / len(gaps)

    if 240 <= med <= 360 and ratio >= 0.60:
        h1.append((host, domain, len(times), round(med, 2),
                   round(ratio * 100, 2), domain in known))

# H2: >=20 distinct NXDOMAIN registered domains per host/day.
h2_groups = defaultdict(set)
for r in records:
    if r["rcode"] == "NXDOMAIN" and r["hostname"] and r["domain"]:
        day = r["ts"].astimezone(IST).date()
        h2_groups[(r["hostname"], day)].add(r["domain"])

h2 = [
    (host, day, len(domains), domains.issubset(known))
    for (host, day), domains in h2_groups.items()
    if len(domains) >= 20
]

# H3: >=100 TXT queries and >=50 unique names per host/domain/hour.
h3_groups = defaultdict(list)
for r in records:
    if r["qtype"] == "TXT" and r["hostname"] and r["domain"]:
        hour = r["ts"].astimezone(IST).replace(
            minute=0, second=0, microsecond=0
        )
        h3_groups[(r["hostname"], r["domain"], hour)].append(r["qname"])

h3 = []
for (host, domain, hour), names in h3_groups.items():
    unique = len(set(names))
    if len(names) >= 100 and unique >= 50:
        h3.append((host, domain, hour, len(names), unique, domain in known))

def report(title, alerts):
    false_count = sum(bool(item[-1]) for item in alerts)
    print(f"\n{title}")
    print("-" * 65)
    print("Raw alerts:", len(alerts))
    print("Known-service false positives:", false_count)
    print("Other alerts requiring investigation:", len(alerts) - false_count)
    for item in alerts:
        print(" ", item)

report("H1 BEACONING", h1)
report("H2 DGA-LIKE", h2)
report("H3 DNS TUNNELLING", h3)
