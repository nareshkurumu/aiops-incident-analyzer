import pandas as pd
import streamlit as st
from pathlib import Path
from analyzer import analyze

st.set_page_config(page_title='AIOps Incident Analyzer', page_icon='🔎', layout='wide')
st.title('AIOps Incident Analyzer')
st.caption('Local ML anomaly detection + deterministic Linux incident triage')
st.warning('Lab demonstration only. Use synthetic or sanitized logs. Recommendations are hypotheses, not verified root causes. No commands are executed.')
upload = st.file_uploader('Upload sanitized text logs (max 1 MB)', type=['log', 'txt'])
if upload is not None and upload.size > 1_000_000:
    st.error('File exceeds 1 MB.')
    st.stop()
source = upload.getvalue().decode('utf-8', errors='replace') if upload else Path(__file__).with_name('sample.log').read_text()
if len(source.splitlines()) > 5000:
    st.info('Only the first 5,000 nonempty lines are analyzed.')
rows = analyze(source.splitlines())
if not rows:
    st.info('No log entries found.')
    st.stop()
df = pd.DataFrame(rows)
a,b,c = st.columns(3)
a.metric('Logs analyzed', len(df)); b.metric('Warnings', int((df.severity=='warning').sum())); c.metric('Critical', int((df.severity=='critical').sum()))
st.bar_chart(df.severity.value_counts())
selected = st.multiselect('Severity', ['critical','warning','info'], default=['critical','warning','info'])
st.dataframe(df[df.severity.isin(selected)], hide_index=True, use_container_width=True)
