"""Vulnerability dashboard. Run: .venv/bin/streamlit run dashboard/app.py"""
import sys
from html import escape
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

# Streamlit only puts dashboard/ on the path; triage/ is one level up.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from triage.db import connect  # noqa: E402

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
SEVERITY_COLORS = ["#d92d2d", "#f47230", "#f2c200", "#257de0", "#8c8c8c"]
BLUE, TEAL, VIOLET, INK = "#257de0", "#00a888", "#6a4ce2", "#191919"
SEVERITY_CHART_HEIGHT = 340  # includes axis and legend, so keep it generous
ROWS_PER_PAGE = 500  # python-3.8 has 16,000+ findings; too many for one HTML table
TABLE_COLUMNS = {
    "priority_rank": "Rank", "cve_id": "ID", "package_name": "Package",
    "installed_version": "Installed", "fixed_version": "Fixed in", "severity": "Severity",
    "cvss_score": "CVSS", "score_source": "Score source", "title": "Title",
}
TABLE_CSS = """<style>
.findings { height: 600px; overflow: auto; border: 1px solid #ddd; border-radius: 8px; }
.findings table { width: 100%; border-collapse: separate; border-spacing: 0; font-size: 13px; }
.findings th { position: sticky; top: 0; background: #f7f7f5; text-align: left; }
.findings th, .findings td { padding: 6px 8px; border-bottom: 1px solid #e6e6e6;
    white-space: nowrap; max-width: 130px; overflow: hidden; text-overflow: ellipsis; }
.findings td.title { max-width: 215px; cursor: help; }
</style>"""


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


def findings_table(df):
    """HTML table: st.dataframe cannot show a cell's full text on hover."""
    def cell(column, value):
        if pd.isna(value):
            text = "none"
        elif column == "cvss_score":
            text = f"{value:.1f}"
        else:
            text = escape(str(value))  # scan data is untrusted
        return f'<td class="{column}" title="{text}">{text}</td>'

    header = "".join(f"<th>{label}</th>" for label in TABLE_COLUMNS.values())
    rows = "".join(
        "<tr>" + "".join(cell(c, v) for c, v in zip(TABLE_COLUMNS, row)) + "</tr>"
        for row in df[list(TABLE_COLUMNS)].itertuples(index=False)
    )
    return (f'{TABLE_CSS}<div class="findings"><table><thead><tr>{header}</tr></thead>'
            f"<tbody>{rows}</tbody></table></div>")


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
    pages = (len(df) - 1) // ROWS_PER_PAGE + 1
    page = 1
    if pages > 1:
        page = st.number_input(f"Page (1-{pages}, {ROWS_PER_PAGE} findings each)", 1, pages,
                               key=f"page-{image}-{scan_type}", width=260)
    start = (page - 1) * ROWS_PER_PAGE
    st.html(findings_table(df.iloc[start:start + ROWS_PER_PAGE]))


if __name__ == "__main__":
    main()
