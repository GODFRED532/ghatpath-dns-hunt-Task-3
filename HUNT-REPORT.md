# DNS Threat Hunt Report

## Executive Summary
Analysis covered 120,605 cleaned DNS records from 16–22 November 2026.
Three principal investigation candidates were identified: beaconing, DGA-like activity and possible DNS tunnelling.
A fourth lookalike-domain candidate requires further investigation.
DNS evidence alone does not establish malware infection or confirmed data exfiltration.

## H1 – Possible DNS Beaconing

**Host:** BGM-CTR-02  
**Domain:** cdn-mirror-sync.example  
**Queries:** 1,562  
**Period:** 17–22 November 2026

The host queried one domain at a near-regular interval.
The median interval was 297.11 seconds, with 1,043 intervals within ±10% of 300 seconds.
Queries occurred throughout the day and night.
Activity continued after the 20 November restart recorded in CHG-2026-121.
This is suspicious beacon-like behaviour and requires endpoint investigation.

## H2 – DGA-like Activity

**Host:** HQ-LT-ACC07  
**Period:** 19–21 November 2026

Daily distinct NXDOMAIN domains:
- 19 November: 23.
- 20 November: 32.
- 21 November: 17.

A separate successful A-query domain appeared on each day:
- bzd4oepvbncride.example
- vxecauqwrzert.example
- ijskfrgluefp.example

The successful domains were separate from the NXDOMAIN names.
This pattern is consistent with DGA-like activity but does not prove malware.
Printer WPAD noise was excluded from the investigation.

## H3 – Possible DNS Tunnelling

**Host:** HQ-SRV-RPT01  
**Domain:** cloudsync-backup.example  
**Date:** 21 November 2026  
**Time:** 01:11–02:35 IST

The host generated 1,063 queries, including 1,062 TXT queries and 1,041 unique query names.
The TXT activity contained long, structured, base32-compatible labels.
Local reconstruction produced a CSV-like payload of 72,657 bytes, with 1,200 data rows and 8 columns.
There were 3,114 missing sequence identifiers across the observed range, so capture completeness is unverified.
Payload contents are intentionally excluded from this report.
The activity is strongly suspicious for DNS-based data transfer; the actual destination and successful exfiltration are not established by DNS logs alone.

## H4 – Rare and Lookalike Domain

**Host:** BGM-CTR-02  
**Domain:** ghatpaht-refunds.example  
**Date:** 17 November 2026

Two A queries were observed, with no answers recorded.
The spelling resembles the commonly used ghatpath.example domain.
The activity occurred shortly before the beaconing domain was first observed.
This is a low-volume lookalike candidate requiring further investigation, not a confirmed malicious domain.

## Timeline

| Date | Event |
|---|---|
| 17 Nov | Lookalike-domain queries and beaconing activity begin |
| 19 Nov | ISP threat notice date; HQ-LT-ACC07 DGA-like activity observed |
| 20 Nov | BGM-CTR-02 restarted; beaconing continues |
| 21 Nov | HQ-SRV-RPT01 TXT activity and reconstructed CSV-like payload |
| 22 Nov | BGM-CTR-02 beacon-like activity continues |

## ISP Notification Assessment

The ISP notice states that the shared HQ public IP contacted a threat-listed domain on 19 November.
It does not identify the domain or internal device.
The shared public IP prevents attribution to a specific endpoint from the notice alone.
HQ-LT-ACC07 showed suspicious DNS activity on that date, but this does not prove it triggered the ISP notification.

## Benign Activity and Lookalikes

Known services and documented changes were considered:
- SahyaPay and PaySetu payment services (CHG-2026-118).
- Vaultbox backup service.
- Mapsource mapping service.
- Certificate authority and internal DNS services.
- Printer WPAD misconfiguration (INC-2291).

Rare domains were not automatically classified as malicious.

## Data and Log Limitations

- HQ damaged lines: 3.
- HQ timestamps were parsed as UTC; depot timestamps were parsed as IST (UTC+05:30). Both were converted to a common timezone-aware timeline for analysis, with findings reported in IST.
- Hostnames were mapped using the asset inventory and time-valid DHCP leases, accounting for lease validity and IP reuse.
- Depot damaged lines: 2.
- Combined valid records before deduplication: 120,662.
- Exact duplicates removed: 57.
- Cleaned records: 120,605.
- No hostname mappings were missing.
- Sequence gaps in the reconstructed H3 data prevent confirmation of complete capture.
- DNS logs cannot independently prove endpoint compromise, data ownership, or successful external receipt.

## Recommendations

1. Investigate BGM-CTR-02 for scheduled tasks, persistence and unexplained processes.
2. Investigate HQ-LT-ACC07 and review its endpoint activity around 19–21 November.
3. Investigate HQ-SRV-RPT01 and identify the process generating the unusual TXT traffic.
4. Preserve relevant endpoint, DNS and server logs.
5. Validate proposed blocklist entries before deployment.
6. Confirm the ISP notification details with the provider if possible.
7. Improve DNS monitoring for periodic queries, high NXDOMAIN diversity and unusual TXT volume.
8. Deploy endpoint detection and response monitoring where feasible.

## Overall Conclusion

The investigation identified three high-priority suspicious behaviours and one lookalike-domain candidate.
The evidence supports further incident response, but does not establish a confirmed compromise or successful data exfiltration.
