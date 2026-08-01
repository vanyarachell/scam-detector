"""Streamlit UI for the lightweight scam/phishing message detector."""

import streamlit as st

from scam_detector import analyze_message

st.set_page_config(page_title="Scam / Phishing Message Detector", page_icon="🛡️")

RISK_COLORS = {
    "Low": "#2e7d32",
    "Medium": "#f9a825",
    "High": "#c62828",
}

st.title("🛡️ Scam / Phishing Message Detector")
st.caption("Keyword & regex based, plus local sentiment analysis (VADER) — fully offline, no external APIs.")

message = st.text_area("Paste a message to check:", height=180, placeholder="Paste an email, SMS, or chat message here...")

if st.button("Check", type="primary"):
    if not message.strip():
        st.warning("Please enter a message to analyze.")
    else:
        result = analyze_message(message)
        color = RISK_COLORS.get(result.risk_level, "#888")

        st.markdown(
            f"""
            <div style="padding: 1rem; border-radius: 0.5rem; background-color: {color}22;
                        border: 2px solid {color}; margin-bottom: 1rem;">
                <span style="font-size: 1.4rem; font-weight: bold; color: {color};">
                    {result.risk_level} Risk
                </span>
                <span style="color: {color};"> (score: {result.score})</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.subheader("Why this score:")
        for reason in result.reasons:
            st.write(f"- {reason}")

        if result.sentiment_compound is not None:
            st.caption(f"Sentiment compound score: {result.sentiment_compound:.2f} (range -1 to 1, more negative = more alarming tone)")

st.divider()
st.caption("Heuristic detector: keyword/regex matching + local VADER sentiment analysis. No messages are sent anywhere.")
