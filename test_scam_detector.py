"""Quick sanity tests against realistic scam/phishing examples and a normal message."""

from scam_detector import analyze_message

SAMPLES = [
    (
        "Bank OTP phishing",
        "URGENT: Your account will be suspended in 24 hours. Verify your account "
        "now and enter your OTP to avoid suspension: http://bit.ly/verify-now",
        "High",
    ),
    (
        "Prize/lottery scam",
        "Congratulations! You have won a $1000 gift card. Click here to claim your "
        "prize before it expires: http://claim-prize.xyz",
        "High",
    ),
    (
        "Fake IT support password reset",
        "This is IT Support. We detected unusual activity on your account. Please "
        "reply with your username and password immediately or your account will be locked.",
        "High",
    ),
    (
        "Delivery/refund scam",
        "Your package could not be delivered. Pay a small fee via gift card or "
        "bitcoin within 12 hours to reschedule delivery, or it will be returned.",
        "High",
    ),
    (
        "Normal message from a friend",
        "Hey, are we still on for lunch tomorrow at noon? Let me know if 1pm works better for you.",
        "Low",
    ),
    (
        "Normal work email",
        "Hi team, attached is the updated project timeline for Q3. Let me know if you have questions.",
        "Low",
    ),
]


def run():
    passed = 0
    for name, message, expected in SAMPLES:
        result = analyze_message(message)
        status = "PASS" if result.risk_level == expected else "FAIL"
        passed += status == "PASS"
        print(f"[{status}] {name}: expected={expected} got={result.risk_level} (score={result.score})")
        for reason in result.reasons:
            print(f"    - {reason}")
        print()

    print(f"{passed}/{len(SAMPLES)} passed")


if __name__ == "__main__":
    run()
