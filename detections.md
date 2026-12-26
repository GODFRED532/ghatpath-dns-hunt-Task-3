# DNS Threat Detection Rules

## Scope
Dataset: 16–22 November 2026.
Sources: HQ and depot DNS logs, DHCP leases, asset inventory and change log.
All analysis is offline. Findings are recommendations, not confirmed compromise.

## H1 – DNS Beaconing

**Detection logic**
- Group DNS queries by hostname and registered domain.
- Identify hosts repeatedly querying one domain.
- Calculate time intervals between consecutive queries.
- Require at least 100 queries over at least 12 hours.
- Require a median interval between 240 and 360 seconds.
- Alert when at least 60% of intervals fall within the fixed 270–330 second window.
- Review activity across working and non-working hours.

**Pseudocode**
1. Group queries by hostname and domain.
2. Sort timestamps.
3. Calculate consecutive time differences.
4. Calculate median interval.
5. Count intervals within ±10% of the median.
6. Apply the volume, duration, median and fixed-window regularity thresholds.

**Weekly replay results**
- 5 host/domain alerts met the revised threshold.
- 4 were benign scheduled kiosk heartbeats to ghatpath.example.
- 1 unknown-domain candidate: BGM-CTR-02 and cdn-mirror-sync.example.

**Investigation**
BGM-CTR-02 queried cdn-mirror-sync.example 1,562 times.
Median interval: 297.11 seconds.
1,043 of 1,561 intervals (66.82%) fell within 270–330 seconds.
Activity continued after the 20 November restart.

## H2 – DGA-like DNS Activity

**Detection logic**
- Group NXDOMAIN responses by hostname and day.
- Alert when a host generates at least 20 distinct failed registered domains in one day.
- Check entropy and successful responses separately.
- Exclude known printer WPAD noise and documented misconfigurations.

**Pseudocode**
1. Group NXDOMAIN queries by hostname and date.
2. Count unique failed registered domains.
3. Calculate queried-label entropy.
4. Identify successful A responses separately.
5. Alert on high domain diversity and repeated bursts.

**Investigation**
HQ-LT-ACC07 showed:
- 19 November: 23 distinct NXDOMAIN domains.
- 20 November: 32 distinct NXDOMAIN domains.
- 21 November: 17 distinct NXDOMAIN domains.

A separate successful A domain appeared on each day. This is DGA-like behaviour, not proof of malware.

## H3 – DNS Tunnelling

**Detection logic**
- Alert on high TXT volume from one host to one domain.
- Review unique query names and label lengths.
- Identify repeated encoded-looking labels.
- Check whether query labels can be reconstructed into structured data.

**Thresholds**
- At least 100 TXT queries per host/domain within one hour.
- At least 50 unique query names.
- Investigate long labels and unusual encoding patterns.

**Pseudocode**
1. Group TXT queries by hostname and registered domain.
2. Count total queries and unique query names.
3. Measure label lengths and entropy.
4. Identify repeated label structures.
5. Test decoding locally without publishing payload contents.
6. Record data type, size and row counts only.

**Investigation**
HQ-SRV-RPT01 queried cloudsync-backup.example 1,063 times.
There were 1,062 TXT queries and 1,041 unique query names.
A reconstructed CSV-like payload contained 72,657 bytes, 1,200 data rows and 8 columns.
Sequence gaps mean capture completeness is unverified.

## Allow-list and False-positive Handling

Review known services before raising alerts:
- gcl.internal – internal DNS.
- avshield.example – endpoint protection service.
- osvendor.example and osupdates.example – operating-system services.
- vaultbox.example – known backup service.
- mapsource.example – known mapping service.
- certauthority.example – certificate authority.
- sahyapay.example and paysetu.example – documented payment services.
- Printer WPAD activity – known misconfiguration INC-2291.

Do not automatically suppress all activity from an allow-listed domain. Review unexpected hosts, query types and volume changes.

## Weekly Alert Summary

Results from replaying the stated thresholds across the cleaned week:

| Rule | Alerts | Known-service false positives | Requiring investigation |
|---|---:|---:|---:|
| H1 Beaconing | 5 | 4 | 1 |
| H2 DGA-like | 2 | 0 | 2 |
| H3 DNS tunnelling | 2 hourly alerts | 0 | 2 hourly alerts |

**H1:** Four alerts were scheduled kiosk heartbeats to ghatpath.example (PUN-KSK-01, GOA-KSK-01, BGM-KSK-01 and KLP-KSK-01). One alert was the BGM-CTR-02 candidate.

**H2:** Two host/day alerts occurred on HQ-LT-ACC07 (19 and 20 November). The 21 November count of 17 distinct failed domains did not meet the threshold of 20. Printer WPAD noise did not meet the distinct-domain threshold.

**H3:** Two hourly alerts occurred on HQ-SRV-RPT01 for cloudsync-backup.example, during the 01:00 and 02:00 IST hours. Both require investigation.

Benign examples reviewed include SahyaPay payment activity, Vaultbox backup activity, Mapsource mapping activity and the documented printer WPAD misconfiguration.

False positives here mean alerts explained by documented known services or configuration. These are dataset replay counts, not a production detection rate.

## Recommended Response

1. Preserve DNS and endpoint evidence.
2. Investigate the affected hosts.
3. Review scheduled tasks, services and startup entries.
4. Check server and endpoint logs around the identified windows.
5. Validate proposed blocklist entries before deployment.
6. Do not treat DNS evidence alone as proof of data exfiltration or malware.
