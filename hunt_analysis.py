import sys
from pathlib import Path
from collections import Counter

from starter.dnshunt import (
    IST,
    parse_hq_line,
    parse_depot_line,
    read_log,
    normalise_qname,
    registered_domain,
    Leases,
)

BASE = Path(__file__).resolve().parent

# Read both DNS logs locally
hq, hq_damaged = read_log(
    BASE / "logs/dns-hq.jsonl.gz",
    parse_hq_line
)

depots, depot_damaged = read_log(
    BASE / "logs/dns-depots.log.gz",
    parse_depot_line
)

# Combine records
records = hq + depots

# Remove exact duplicate parsed records before normalising DNS names
unique = {}
for record in records:
    key = (
        record["ts"],
        record["client"],
        record["qname"],
        record["qtype"],
        record["rcode"],
        tuple(record["answers"]),
        record["resp_len"],
        record["source"],
        record.get("ancount"),
    )
    unique[key] = record

records = list(unique.values())

# Normalise DNS names after deduplication
for record in records:
    record["qname"] = normalise_qname(record["qname"])

# Map IP addresses to hostnames
leases = Leases(
    BASE / "network/dhcp_leases.csv",
    BASE / "network/assets.csv"
)

unmapped = 0

for record in records:
    record["hostname"] = leases.host_at(
        record["client"],
        record["ts"]
    )

    if record["hostname"] is None:
        unmapped += 1

# Sort chronologically
records.sort(key=lambda r: r["ts"])

# Report
print("=" * 55)
print("GHATPATH DNS THREAT HUNT - DATASET SUMMARY")
print("=" * 55)

print(f"HQ valid records:       {len(hq):,}")
print(f"Depot valid records:    {len(depots):,}")
print(f"HQ damaged lines:       {hq_damaged:,}")
print(f"Depot damaged lines:    {depot_damaged:,}")
print(f"Combined before dedup:  {len(hq) + len(depots):,}")
print(f"Combined after dedup:   {len(records):,}")
print(f"Duplicates removed:     {len(hq) + len(depots) - len(records):,}")
print(f"Unmapped records:       {unmapped:,}")

print("\nTop 15 hostnames:")
for hostname, count in Counter(
    r["hostname"] for r in records if r["hostname"]
).most_common(15):
    print(f"{count:8,}  {hostname}")

print("\nTop 15 registered domains:")
for domain, count in Counter(
    registered_domain(r["qname"]) for r in records
).most_common(15):
    print(f"{count:8,}  {domain}")

print("\nQuery types and results:")
for (qtype, rcode), count in sorted(
    Counter((r["qtype"], r["rcode"]) for r in records).items()
):
    print(f"{qtype:6} {rcode:10} {count:8,}")

print("\nTime range (IST):")
if records:
    print("First:", records[0]["ts"].astimezone(IST))
    print("Last: ", records[-1]["ts"].astimezone(IST))

# Save the cleaned dataset for subsequent local analysis
import json

output = BASE / "clean_dns.jsonl"

with output.open("w", encoding="utf-8") as f:
    for record in records:
        row = dict(record)
        row["ts"] = record["ts"].isoformat()
        f.write(json.dumps(row) + "\n")

print(f"\nClean dataset saved to: {output.name}")
print("Raw DNS logs were not modified.")
