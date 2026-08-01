# scam-detector

AI-powered scam/phishing message detector — built at AI Hack Day Brisbane 2026.

Paste in a message (email, SMS, chat) and get an instant **Low / Medium / High**
risk score, with the specific reasons behind it. Fully self-contained — no
external APIs, no credentials, no network calls.

![Screenshot of the detector flagging a phishing message as High Risk, with reasons listed](docs/demo.png)

## How it works

- **Keyword + regex matching** across three categories: urgency language
  ("act now", "account will be suspended"), credential requests (OTP,
  password, PIN, wire transfer), and reward/threat bait ("you've won",
  lottery, legal action)
- **Local sentiment analysis** ([VADER](https://github.com/cjhutto/vaderSentiment))
  flags an alarming or high-pressure tone
- Each signal adds weighted points to a score, which maps to a risk level —
  every flagged message comes with a plain-English list of why

## Run it

```bash
pip install -r requirements.txt
streamlit run app.py
```

Opens a browser UI with a text box, a **Check** button, and a colored risk
label with reasons.

## Run the tests

```bash
python3 test_scam_detector.py
```

Validates the detector against realistic scam examples (OTP phishing, prize
scams, fake IT support, delivery scams) plus normal messages, to confirm it
discriminates correctly.

## Files

| File | Purpose |
|---|---|
| `scam_detector.py` | Core detection logic — scoring, keyword/regex rules, sentiment |
| `app.py` | Streamlit UI |
| `test_scam_detector.py` | Sanity tests against sample messages |

## Roadmap

- **v2 (optional):** swap or augment the local sentiment layer with
  [Azure Text Analytics](https://azure.microsoft.com/en-us/products/ai-services/ai-language)
  for ML-based sentiment, once Azure credentials are available.
