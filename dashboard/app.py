"""Streamlit dashboard: python -m streamlit run dashboard/app.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from app import db  # noqa: E402
from app.analyzer import analyze_log, analyze_payload  # noqa: E402

SAMPLE = Path(__file__).resolve().parents[1] / "sample_data" / "access.log"
MAX_BYTES = 5_000_000

st.set_page_config(page_title="SQL Injection Detector", layout="wide")
st.title("SQL Injection Detector")
st.caption("Heuristic text analysis only: nothing is executed or sent. Findings are for review and cannot show an attack succeeded.")

check, logs = st.tabs(["Check a payload", "Analyze an access log"])

with check:
    value = st.text_input("Request value or URL to check", key="payload")
    if value:
        result = analyze_payload(value)
        if result["flagged"]:
            st.error(f"Flagged ({result['severity']})")
            st.dataframe(pd.DataFrame(result["indicators"]), use_container_width=True, hide_index=True)
        else:
            st.success("No indicators matched. This does not prove the input is safe.")

with logs:
    with st.sidebar:
        st.header("Log settings")
        threshold = st.slider("Flagged requests for scanning alert", 2, 50, 5)
        window = st.slider("Window (seconds)", 5, 600, 60)
        source = st.radio("Log source", ["Sample log", "Upload log"])
    text, name = None, "sample access.log"
    if source == "Sample log":
        text = SAMPLE.read_text(encoding="utf-8")
    else:
        upload = st.file_uploader("Upload an access log", type=["log", "txt"])
        if upload is not None:
            if upload.size > MAX_BYTES:
                st.error("File is too large (limit 5 MB).")
            else:
                text, name = upload.getvalue().decode("utf-8", errors="replace"), upload.name
    if text:
        report = analyze_log(text.splitlines(), threshold, window)
        s = report["summary"]
        cols = st.columns(4)
        cols[0].metric("Requests", s["requests"])
        cols[1].metric("Flagged requests", s["flagged_requests"])
        cols[2].metric("Flagged IPs", s["flagged_ips"])
        cols[3].metric("Skipped lines", s["skipped_lines"])
        if report["sources"]:
            st.subheader("Sources")
            st.dataframe(pd.DataFrame(report["sources"]), use_container_width=True, hide_index=True)
            st.subheader("Findings")
            st.dataframe(pd.DataFrame(report["findings"]).drop(columns=["snippet"]),
                         use_container_width=True, hide_index=True)
            counts = pd.Series([i for f in report["findings"] for i in f["indicators"]]).value_counts()
            st.bar_chart(counts)
        else:
            st.success("No findings with the current settings.")
        if st.button("Save this run to the database"):
            st.success(f"Saved as run {db.save_run(report, name)}.")
    else:
        st.info("Choose the sample log or upload a file to begin.")

    st.subheader("Stored runs and top sources")
    left, right = st.columns(2)
    left.dataframe(pd.DataFrame(db.list_runs(20)), use_container_width=True, hide_index=True)
    right.dataframe(pd.DataFrame(db.top_sources(10)), use_container_width=True, hide_index=True)
