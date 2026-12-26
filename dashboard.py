import streamlit as st
import pandas as pd
from pathlib import Path

st.set_page_config(
    page_title="DNS Threat Hunt Dashboard",
    page_icon="🛡️",
    layout="wide"
)

BASE = Path(__file__).resolve().parent

st.title("🛡️ DNS Threat Hunt Dashboard")
st.caption("Ghatpath Coach Lines | Investigation period: 16–22 November 2026")

# Load findings
findings_file = BASE / "findings.csv"
blocklist_file = BASE / "blocklist.txt"

try:
    df = pd.read_csv(findings_file)
except Exception as error:
    st.error(f"Could not load findings.csv: {error}")
    st.stop()

required = {
    "finding_id", "hypothesis", "verdict", "hostname",
    "domain", "first_seen_ist", "last_seen_ist",
    "query_count", "key_metric", "evidence"
}

if not required.issubset(df.columns):
    st.error("findings.csv is missing required columns.")
    st.stop()

# Summary metrics
total = len(df)
malicious = int((df["verdict"] == "malicious").sum())
benign = int((df["verdict"] == "benign").sum())
follow_up = int((df["verdict"] == "needs_follow_up").sum())

a, b, c, d = st.columns(4)
a.metric("Total findings", total)
b.metric("Malicious", malicious)
c.metric("Benign", benign)
d.metric("Needs follow-up", follow_up)

st.divider()

# Verdict chart
left, right = st.columns(2)

with left:
    st.subheader("Findings by verdict")
    verdict_counts = df["verdict"].value_counts()
    st.bar_chart(verdict_counts)

with right:
    st.subheader("Findings by hypothesis")
    hypothesis_counts = df["hypothesis"].value_counts().sort_index()
    st.bar_chart(hypothesis_counts)

st.divider()

# Interactive filters
st.subheader("Investigation findings")

verdict_options = sorted(df["verdict"].dropna().unique())
host_options = sorted(df["hostname"].dropna().unique())

f1, f2 = st.columns(2)
with f1:
    selected_verdicts = st.multiselect(
        "Filter by verdict",
        verdict_options,
        default=verdict_options
    )

with f2:
    selected_hosts = st.multiselect(
        "Filter by hostname",
        host_options,
        default=host_options
    )

filtered = df[
    df["verdict"].isin(selected_verdicts)
    & df["hostname"].isin(selected_hosts)
]

st.dataframe(
    filtered[
        ["finding_id", "hypothesis", "verdict", "hostname",
         "domain", "first_seen_ist", "last_seen_ist",
         "query_count", "key_metric"]
    ],
    use_container_width=True,
    hide_index=True
)

st.caption(f"Showing {len(filtered)} of {total} findings.")

st.divider()

# Detection replay
st.subheader("Detection replay results")

replay = pd.DataFrame({
    "Rule": ["H1 Beaconing", "H2 DGA-like", "H3 DNS tunnelling"],
    "Alerts": [5, 2, 2],
    "Known-service false positives": [4, 0, 0],
    "Requiring investigation": [1, 2, 2]
})

st.dataframe(replay, use_container_width=True, hide_index=True)

st.info(
    "Replay produced 9 alerts: 4 known-service false positives "
    "and 5 alerts requiring investigation. H3's two alerts are "
    "hourly alerts from the same server/domain."
)

st.divider()

# Blocklist
st.subheader("Proposed blocklist")

if blocklist_file.exists():
    domains = [
        line.strip()
        for line in blocklist_file.read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    st.write(f"**{len(domains)} proposed domains**")
    st.code("\n".join(domains), language="text")
else:
    st.warning("blocklist.txt was not found.")

st.warning(
    "These are investigation recommendations only. "
    "No domains are blocked or contacted by this dashboard."
)

st.caption(
    "Offline analysis dashboard | DNS evidence alone does not "
    "confirm malware infection or successful data exfiltration."
)
