"""Vulnerability dashboard. Run: .venv/bin/streamlit run dashboard/app.py"""
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

# Streamlit only puts dashboard/ on the path; triage/ is one level up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from triage.db import connect  # noqa: E402

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
BLUE, ORANGE, INK = "#257de0", "#f47230", "#191919"


def query(sql, params=()):
    with connect() as conn:
        cur = conn.execute(sql, params)
        return pd.DataFrame(cur.fetchall(), columns=[c.name for c in cur.description])


@st.cache_data(ttl=60)
def load_scans():
    return query("SELECT image_name, image_ref, scan_type, scanned_at FROM scans"
                 " ORDER BY image_name, scan_type")


@st.cache_data(ttl=60)
def load_findings(image_name, scan_type):
    return query(
        "SELECT priority_rank, cve_id, package_name, installed_version, fixed_version,"
        " severity, cvss_score::float8 AS cvss_score, score_source, title, fixable"
        " FROM prioritized_findings WHERE image_name = %s AND scan_type = %s"
        " ORDER BY priority_rank",
        (image_name, scan_type),
    )


def bar_chart(data, x, y, order):
    """Horizontal bars, with the value at the end of each bar."""
    base = alt.Chart(data).encode(
        x=alt.X(x, title="Findings", axis=alt.Axis(tickMinStep=1, format=",d"),
                scale=alt.Scale(domainMax=int(data[x].max() * 1.1) + 1)),  # room for labels
        y=alt.Y(y, title=None, sort=order, axis=alt.Axis(labelLimit=220)),
        tooltip=[y, alt.Tooltip(x, format=",")],
    )
    bars = base.mark_bar(color=BLUE, size=20, cornerRadiusEnd=4)
    labels = base.mark_text(align="left", dx=4, color=INK).encode(text=alt.Text(x, format=","))
    return (bars + labels).properties(height=32 * len(order) + 50)


def severity_chart(df):
    data = (df["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
            .rename_axis("Severity").reset_index(name="Findings"))
    return bar_chart(data, "Findings", "Severity", SEVERITIES)


def fixable_chart(df):
    data = (df.assign(Status=df["fixable"].map({True: "Fixable", False: "Unfixable"}))
            .groupby(["severity", "Status"]).size().reset_index(name="Findings")
            .rename(columns={"severity": "Severity"}))
    return alt.Chart(data).mark_bar(size=20).encode(
        x=alt.X("sum(Findings)", title="Findings", axis=alt.Axis(tickMinStep=1, format=",d")),
        y=alt.Y("Severity", title=None, sort=SEVERITIES, scale=alt.Scale(domain=SEVERITIES)),
        color=alt.Color("Status", title=None, legend=alt.Legend(orient="top"),
                        scale=alt.Scale(domain=["Fixable", "Unfixable"], range=[BLUE, ORANGE])),
        order=alt.Order("Status"),
        tooltip=["Severity", "Status", alt.Tooltip("sum(Findings)", title="Findings", format=",")],
    ).properties(height=210)


def packages_chart(df):
    counts = df.groupby("package_name").size().reset_index(name="Findings")
    top = (counts.rename(columns={"package_name": "Package"})
           .sort_values(["Findings", "Package"], ascending=[False, True]).head(10))
    return bar_chart(top, "Findings", "Package", top["Package"].tolist())


def main():
    st.set_page_config(page_title="Container Vulnerability Triage", layout="wide")
    st.title("Container Vulnerability Triage")

    scans = load_scans()
    if scans.empty:
        st.info("No scans loaded. Run: python -m triage.parse_load baseline")
        return

    image = st.sidebar.selectbox("Image", scans["image_name"].unique())
    scans = scans[scans["image_name"] == image]
    scan_type = st.sidebar.selectbox("Scan type", scans["scan_type"])
    scan = scans[scans["scan_type"] == scan_type].iloc[0]
    st.caption(f"{scan['image_ref']}, scanned {scan['scanned_at']:%Y-%m-%d %H:%M} UTC")

    df = load_findings(image, scan_type)
    if df.empty:
        st.success("No findings in this scan.")
        return

    total, critical, high, fixable = st.columns(4)
    total.metric("Total findings", f"{len(df):,}")
    critical.metric("Critical", f"{(df['severity'] == 'CRITICAL').sum():,}")
    high.metric("High", f"{(df['severity'] == 'HIGH').sum():,}")
    fixable.metric("Fixable", f"{df['fixable'].mean():.1%}")

    left, right = st.columns(2)
    left.subheader("Findings by severity")
    left.altair_chart(severity_chart(df), width="stretch")
    right.subheader("Fixable vs unfixable")
    right.altair_chart(fixable_chart(df), width="stretch")

    st.subheader("Top 10 packages by findings")
    st.altair_chart(packages_chart(df), width="stretch")

    st.subheader("Prioritized findings")
    st.caption("Ordered by severity, then fixable first, then CVSS score. Score source: "
               "nvd = real NVD score, derived = estimated from severity, none = no score.")
    st.dataframe(
        df.drop(columns="fixable"), hide_index=True, width="stretch",
        column_config={
            "priority_rank": "Rank", "cve_id": "ID", "package_name": "Package",
            "installed_version": "Installed", "fixed_version": "Fixed in",
            "severity": "Severity", "score_source": "Score source", "title": "Title",
            "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f"),
        },
    )


if __name__ == "__main__":
    main()
