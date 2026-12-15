import streamlit as st
import pandas as pd
from scanner import scan

st.set_page_config(page_title="ScamShield India", page_icon="🛡️", layout="centered")
st.title("🛡️ ScamShield India")
st.caption("Paste any SMS / WhatsApp message / link. Get an instant scam-risk report with reasons.")

SAMPLES = {
    "KYC scam": "URGENT: Your SBI account will be blocked today! Update KYC now: http://sbi-kyc-update.xyz/login and share OTP",
    "Digital arrest": "This is CBI officer. A police case is filed against your Aadhaar for money laundering. Install AnyDesk immediately to avoid arrest warrant.",
    "Job scam": "Work from home! Earn Rs 5000 per day, part time task based job. Join Telegram group: bit.ly/earn-now. Registration fee 500.",
    "Normal message": "Hi, your Amazon order has been delivered. Track it in the app. Thanks for shopping!",
}

if "history" not in st.session_state:
    st.session_state.history = []

choice = st.selectbox("Try a sample (optional)", ["-- write your own --"] + list(SAMPLES))
default = SAMPLES.get(choice, "")
text = st.text_area("Message or link", value=default, height=150, key=f"t_{choice}")

if st.button("🔍 Scan", type="primary") and text.strip():
    r = scan(text)
    st.session_state.history.append({"Message": text[:50] + "...", "Score": r["score"], "Verdict": r["verdict"]})
    color = {"HIGH RISK": "red", "SUSPICIOUS": "orange", "LOOKS SAFE": "green"}[r["verdict"]]
    st.markdown(f"### Verdict: :{color}[{r['verdict']}]  |  Risk score {r['score']}/100")
    st.progress(r["score"] / 100)
    if r["reasons"]:
        st.subheader("Why we flagged it")
        st.dataframe(pd.DataFrame(r["reasons"]).rename(columns=str.title), hide_index=True, use_container_width=True)
    else:
        st.success("No known scam patterns found. Still, never share OTP/PIN with anyone.")
    if r["verdict"] != "LOOKS SAFE":
        st.warning("**What to do:** Don't click links, don't share OTP/PIN, don't install apps. "
                   "Report at **cybercrime.gov.in** or call **1930** (India cybercrime helpline).")

if st.session_state.history:
    st.subheader("Scan history (this session)")
    st.dataframe(pd.DataFrame(st.session_state.history), hide_index=True, use_container_width=True)

st.divider()
st.caption("Rule-based engine: 9 scam categories + URL heuristics (lookalike brands, shorteners, risky TLDs, IP hosts, punycode).")