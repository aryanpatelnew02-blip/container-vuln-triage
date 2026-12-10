"""Vulnerability dashboard. Run: .venv/bin/streamlit run dashboard/app.py"""
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

# Streamlit only puts dashboard/ on the path; triage/ is one level up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from triage.compare import (  # noqa: E402
    compare_all, db_dates, db_warning, iteration_rows, new_critical_high, pct)
from triage.db import connect  # noqa: E402

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_COLORS = ["#d92d2d", "#f47230", "#f2c200", "#257de0", "#8c8c8c"]
BLUE, LIGHT_BLUE, TEAL, VIOLET, INK = "#257de0", "#84b9f3", "#00a888", "#6a4ce2", "#191919"
SEVERITY_CHART_HEIGHT = 340  # includes axis and legend, so keep it generous


def query(sql, params=()):
    with connect() as conn:
        cur = conn.execute(sql, params)
        return pd.DataFrame(cur.fetchall(), columns=[c.name for c in cur.description])


@st.cache_data(ttl=60)
def load_scans():
    return query("SELECT image_name, image_ref, scan_type, scanned_at FROM latest_scans"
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


@st.cache_data(ttl=60)
def load_comparison():
    with connect() as conn:
        return compare_all(conn), iteration_rows(conn)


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


def severity_axis():
    """Same five rows, in the same order, on every severity chart."""
    return alt.Y("Severity:N", title=None, scale=alt.Scale(domain=SEVERITIES),
                 axis=alt.Axis(labelOverlap=False))


def count_axis(max_value, label_room):
    """Findings axis with spare room on the right for the count labels."""
    return alt.X("Findings:Q", title="Findings", axis=alt.Axis(format=",d", tickCount=5),
                 scale=alt.Scale(domain=[0, max(max_value, 1) * label_room], nice=False))


def severity_chart(df):
    data = (df["severity"].value_counts().reindex(SEVERITIES, fill_value=0)
            .rename_axis("Severity").reset_index(name="Findings"))
    base = alt.Chart(data).encode(
        x=count_axis(int(data["Findings"].max()), 1.2), y=severity_axis(),
        tooltip=["Severity", alt.Tooltip("Findings", format=",")],
    )
    bars = base.mark_bar(size=20, cornerRadiusEnd=4).encode(
        color=alt.Color("Severity:N", legend=None,
                        scale=alt.Scale(domain=SEVERITIES, range=SEVERITY_COLORS)))
    labels = base.mark_text(align="left", dx=4, color=INK).encode(
        text=alt.Text("Findings", format=","))
    return (bars + labels).properties(height=SEVERITY_CHART_HEIGHT)


def fixable_chart(df):
    counts = (pd.crosstab(df["severity"], df["fixable"])
              .reindex(index=SEVERITIES, columns=[True, False], fill_value=0)
              .set_axis(["Fixable", "Unfixable"], axis=1).rename_axis("Severity"))
    x = count_axis(int(counts.sum(axis=1).max()), 1.4)

    # Precomputed start/end positions: Fixable from zero, then Unfixable on top.
    segments = counts.reset_index().melt("Severity", var_name="Status", value_name="Count")
    fixable = segments["Severity"].map(counts["Fixable"])
    is_fixable = segments["Status"] == "Fixable"
    segments["Findings"] = fixable.where(~is_fixable, 0)
    segments["End"] = segments["Findings"] + segments["Count"]
    bars = alt.Chart(segments).mark_bar(size=20).encode(
        x=x, x2="End:Q", y=severity_axis(),
        color=alt.Color("Status:N", title=None, legend=alt.Legend(orient="top"),
                        scale=alt.Scale(domain=["Fixable", "Unfixable"], range=[TEAL, VIOLET])),
        tooltip=["Severity", "Status", alt.Tooltip("Count", title="Findings", format=",")],
    )
    # One label per row: many segments are too thin to hold their own number.
    totals = counts.assign(
        Findings=counts.sum(axis=1),
        Label=[f"{f:,} / {u:,}" for f, u in zip(counts["Fixable"], counts["Unfixable"])],
    ).reset_index()
    labels = alt.Chart(totals).mark_text(align="left", dx=4, color=INK).encode(
        x=x, y=severity_axis(), text="Label:N")
    return (bars + labels).properties(height=SEVERITY_CHART_HEIGHT)


def packages_chart(df):
    counts = df.groupby("package_name").size().reset_index(name="Findings")
    top = (counts.rename(columns={"package_name": "Package"})
           .sort_values(["Findings", "Package"], ascending=[False, True]).head(10))
    return bar_chart(top, "Findings", "Package", top["Package"].tolist())


def show_details(finding):
    """Full details of one finding. st.text is used because scan data is untrusted."""
    with st.container(border=True):
        st.subheader(finding["cve_id"])
        fields = {
            "Package": finding["package_name"],
            "Installed version": finding["installed_version"],
            "Fixed version": "No fix available" if pd.isna(finding["fixed_version"])
            else finding["fixed_version"],
            "Severity": finding["severity"],
            "CVSS": "No score" if pd.isna(finding["cvss_score"])
            else f"{finding['cvss_score']:.1f}",
            "Score source": finding["score_source"],
        }
        for column, (label, value) in zip(st.columns(3) * 2, fields.items()):
            column.caption(label)
            column.text(value)
        st.caption("Title")
        st.text("No title" if pd.isna(finding["title"]) else finding["title"])
        if finding["cve_id"].startswith("CVE-"):
            st.link_button("View on NVD", f"https://nvd.nist.gov/vuln/detail/{finding['cve_id']}")


def before_after_chart(severity):
    """Baseline and rescan bars side by side for each severity."""
    order = ["Before", "After"]
    data = pd.DataFrame([
        {"Severity": sev, "Scan": scan, "Findings": counts[sev]}
        for scan, counts in zip(order, severity) for sev in SEVERITIES])
    base = alt.Chart(data).encode(
        x=count_axis(int(data["Findings"].max()), 1.2), y=severity_axis(),
        yOffset=alt.YOffset("Scan:N", scale=alt.Scale(domain=order)),
        tooltip=["Severity", "Scan", alt.Tooltip("Findings", format=",")],
    )
    bars = base.mark_bar(size=16, cornerRadiusEnd=4).encode(
        color=alt.Color("Scan:N", title=None, legend=alt.Legend(orient="top"),
                        scale=alt.Scale(domain=order, range=[LIGHT_BLUE, BLUE])))
    labels = base.mark_text(align="left", dx=4, color=INK).encode(
        text=alt.Text("Findings", format=","))
    return (bars + labels).properties(height=SEVERITY_CHART_HEIGHT + 60)


def show_comparison():
    results, iterations = load_comparison()
    if not results:
        st.info("No image has been rescanned yet. Run: scripts/scan.sh rescan, then"
                " python -m triage.parse_load rescan")
        return
    if warning := db_warning(db_dates()):
        st.warning(warning)

    st.subheader("CRITICAL + HIGH findings")
    st.caption("Every image, baseline to latest rescan. The sidebar filters do not apply to this tab.")
    for column, (name, r) in zip(st.columns(len(results)), results.items()):
        before, after = r["ch"]
        column.metric(f"{name}: reduction", pct(r["ch"]))
        column.caption(f"{before:,} before, {after:,} after")

    st.subheader("Findings by severity")
    images = [name for name in results if name != "combined"]
    for column, name in zip(st.columns(len(images)), images):
        column.markdown(f"**{name}**")
        column.altair_chart(before_after_chart(results[name]["severity"]), width="stretch")

    if iterations:
        st.subheader("Patch iterations")
        st.dataframe(pd.DataFrame(iterations), hide_index=True, width="stretch")

    st.subheader("What happened to each vulnerability")
    st.caption("Unique IDs. Fixed = gone from every package, still open = in at least one "
               "package, newly introduced = not in the baseline.")
    for column, (title, key) in zip(st.columns(2), [
            ("All severities", "cve_status"), ("CRITICAL + HIGH", "ch_cve_status")]):
        column.markdown(f"**{title}**")
        column.dataframe(
            pd.DataFrame([{"Image": name, **r[key]} for name, r in results.items()]),
            hide_index=True, width="stretch")

    st.subheader("Newly introduced CRITICAL / HIGH")
    st.caption("Existing CVE, new package = already in that image's baseline under another "
               "package name.")
    new = new_critical_high(results)
    if new:
        st.dataframe(pd.DataFrame(new), hide_index=True, width="stretch",
                     height=35 * len(new) + 38,
                     column_config={"Kind": st.column_config.TextColumn(width=200),
                                    "Severity": st.column_config.TextColumn(width=70),
                                    "Image": st.column_config.TextColumn(width=90)})
    else:
        st.success("None.")


def show_scan(image, scan_type, scan):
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
    left.caption("Number of findings")
    left.altair_chart(severity_chart(df), width="stretch")
    right.subheader("Fixable vs unfixable")
    right.caption("Labels show fixable / unfixable")
    right.altair_chart(fixable_chart(df), width="stretch")

    st.subheader("Top 10 packages by findings")
    st.altair_chart(packages_chart(df), width="stretch")

    st.subheader("Prioritized findings")
    st.caption("Ordered by severity, then fixable first, then CVSS score. Score source: "
               "nvd = real NVD score, derived = estimated from severity, none = no score.")
    event = st.dataframe(
        df.drop(columns="fixable"), hide_index=True, width="stretch", height=600,
        key=f"findings-{image}-{scan_type}",  # a new image starts with no selection
        on_select="rerun", selection_mode="single-row",
        column_config={
            "priority_rank": st.column_config.NumberColumn("Rank", width=55),
            "cve_id": st.column_config.TextColumn("ID", width=125),
            "package_name": st.column_config.TextColumn("Package", width=110),
            "installed_version": st.column_config.TextColumn("Installed", width=100),
            "fixed_version": st.column_config.TextColumn("Fixed in", width=100),
            "severity": st.column_config.TextColumn("Severity", width=80),
            "cvss_score": st.column_config.NumberColumn("CVSS", format="%.1f", width=55),
            "score_source": st.column_config.TextColumn("Score source", width=95),
            "title": st.column_config.TextColumn("Title", width="large"),
        },
    )
    selected = event.selection.rows
    if selected and selected[0] < len(df):
        show_details(df.iloc[selected[0]])
    else:
        st.caption("Select a row (checkbox on the left) to see its full details.")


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

    scan_tab, compare_tab = st.tabs(["Scan findings", "Before vs after"])
    with scan_tab:
        show_scan(image, scan_type, scan)
    with compare_tab:
        show_comparison()



if __name__ == "__main__":
    main()
