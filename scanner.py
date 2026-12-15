import re
from urllib.parse import urlparse

RULES = [
    ("Urgency", r"\b(urgent|immediately|within \d+ ?(hours?|hrs?|mins?)|last chance|expires? (today|soon)|abhi|turant|jaldi)\b", 12,
     "Creates panic so you act without thinking"),
    ("Bank/KYC", r"\b(kyc|pan (card )?(update|link)|account (will be )?(blocked|suspended|freeze)|aadhaar (update|link)|debit card (blocked|expired))\b", 25,
     "Fake KYC/account-block threat, a classic bank scam"),
    ("OTP/PIN", r"\b(share|send|tell|enter).{0,25}\b(otp|pin|cvv|password)\b|\botp\b.{0,20}\b(share|send)\b", 30,
     "Asks for OTP/PIN. No real bank ever does this"),
    ("UPI/Payment", r"\b(upi|collect request|scan (the )?qr|pay (rs\.? ?)?\d+ to receive|refund.{0,15}(click|link))\b", 18,
     "UPI trick: you never need to pay/scan to RECEIVE money"),
    ("Prize/Lottery", r"\b(you (have )?won|lottery|lucky draw|congratulations|cashback of|free gift|reward points)\b", 22,
     "Too-good-to-be-true prize bait"),
    ("Job scam", r"\b(work from home|part[- ]time job|earn (rs\.? ?)?\d+ ?(per|/) ?(day|hour)|registration fee|task based|like and earn|telegram (group|channel))\b", 22,
     "Typical fake job / task scam pattern"),
    ("Digital arrest", r"\b(digital arrest|cbi|narcotics|customs (officer|department)|police case|arrest warrant|money laundering)\b", 28,
     "Authority-impersonation threat ('digital arrest' scams)"),
    ("Remote access", r"\b(anydesk|teamviewer|quicksupport|install (this )?app|download apk|\.apk)\b", 28,
     "Tries to install remote-access / malicious app"),
    ("Crypto/Invest", r"\b(guaranteed returns?|double your money|crypto (signal|investment)|100% profit|stock tips?)\b", 20,
     "Unrealistic investment promise"),
]

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "wa.me"}
BAD_TLDS = (".xyz", ".top", ".click", ".icu", ".vip", ".live", ".site", ".online", ".buzz", ".work", ".loan", ".cfd")
BRANDS = {
    "sbi": "sbi.co.in", "hdfc": "hdfcbank.com", "icici": "icicibank.com", "axis": "axisbank.com",
    "paytm": "paytm.com", "phonepe": "phonepe.com", "amazon": "amazon.in", "flipkart": "flipkart.com",
    "irctc": "irctc.co.in", "npci": "npci.org.in", "incometax": "incometax.gov.in", "uidai": "uidai.gov.in",
}
URL_RE = re.compile(r"(https?://[^\s]+|www\.[^\s]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|xyz|top|click|icu|vip|live|site|online|buzz|work|loan|cfd|co|net|org|info)\b[^\s]*)", re.I)


def extract_urls(text):
    return [u.rstrip(".,;)") for u in URL_RE.findall(text)]


def analyze_url(url):
    out = []
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = (parsed.hostname or "").lower()
    if not host:
        return out
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        out.append((35, f"{host}: uses raw IP address instead of a domain"))
    if host in SHORTENERS:
        out.append((20, f"{host}: shortened link hides the real destination"))
    if host.endswith(BAD_TLDS):
        out.append((20, f"{host}: uses a TLD commonly abused for scams"))
    if parsed.scheme == "http":
        out.append((8, f"{host}: not using HTTPS"))
    if "@" in url.split("//")[-1].split("/")[0]:
        out.append((25, "URL contains '@' to disguise the real host"))
    if host.startswith("xn--") or ".xn--" in host:
        out.append((25, f"{host}: punycode domain (lookalike characters)"))
    if host.count("-") >= 3 or host.count(".") >= 4:
        out.append((12, f"{host}: unusually many hyphens/subdomains"))
    for brand, legit in BRANDS.items():
        if brand in host.replace("-", "").replace(".", "") and not (host == legit or host.endswith("." + legit)):
            out.append((38, f"{host}: imitates '{brand.upper()}' but is NOT {legit}"))
            break
    return out


def scan(text):
    reasons, score = [], 0
    low = text.lower()
    for cat, pat, w, why in RULES:
        m = re.search(pat, low, re.I)
        if m:
            score += w
            reasons.append({"category": cat, "evidence": m.group(0).strip()[:60], "points": w, "why": why})
    urls = extract_urls(text)
    for u in urls:
        for pts, why in analyze_url(u):
            score += pts
            reasons.append({"category": "Link", "evidence": u[:60], "points": pts, "why": why})
    if len(re.findall(r"[A-Z]{4,}", text)) >= 3:
        score += 6
        reasons.append({"category": "Style", "evidence": "ALL CAPS words", "points": 6, "why": "Shouting style is common in scam texts"})
    score = min(score, 100)
    verdict = "HIGH RISK" if score >= 55 else "SUSPICIOUS" if score >= 25 else "LOOKS SAFE"
    return {"score": score, "verdict": verdict, "reasons": reasons, "urls": urls}