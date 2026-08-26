import re
import math
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "banking",
    "confirm", "signin", "password", "webscr", "ebayisapi",
    "paypal", "suspend", "limited", "urgent", "click", "free",
]

SHORTENING_SERVICES = [
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "rebrand.ly",
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def _has_ip_address(hostname: str) -> int:
    ipv4 = r"^(\d{1,3}\.){3}\d{1,3}$"
    return 1 if hostname and re.match(ipv4, hostname) else 0


def extract_features(url: str) -> dict:
    url = (url or "").strip()
    parse_target = url if re.match(r"^[a-zA-Z]+://", url) else "http://" + url
    parsed = urlparse(parse_target)

    hostname = parsed.netloc.split("@")[-1].split(":")[0]
    path = parsed.path or ""
    query = parsed.query or ""

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "count_dots": url.count("."),
        "count_hyphens": url.count("-"),
        "count_at": url.count("@"),
        "count_question_marks": url.count("?"),
        "count_equals": url.count("="),
        "count_underscores": url.count("_"),
        "count_ampersands": url.count("&"),
        "count_percent": url.count("%"),
        "count_slashes": url.count("/"),
        "count_digits": sum(c.isdigit() for c in url),
        "count_subdomains": max(hostname.count(".") - 1, 0),
        "has_ip_address": _has_ip_address(hostname),
        "has_https": 1 if parsed.scheme == "https" else 0,
        "has_port": 1 if parsed.port else 0,
        "has_at_symbol": 1 if "@" in url else 0,
        "has_double_slash_redirect": 1 if "//" in path else 0,
        "has_shortening_service": 1 if any(s in hostname for s in SHORTENING_SERVICES) else 0,
        "suspicious_word_count": sum(1 for w in SUSPICIOUS_WORDS if w in url.lower()),
        "digit_letter_ratio": (
            sum(c.isdigit() for c in url) / max(sum(c.isalpha() for c in url), 1)
        ),
        "hostname_entropy": _shannon_entropy(hostname),
        "query_length": len(query),
        "tld_length": len(hostname.split(".")[-1]) if "." in hostname else 0,
    }
    return features


FEATURE_NAMES = list(extract_features("http://example.com/").keys())


if __name__ == "__main__":
    sample = "http://secure-paypal-login.verify-account.com/webscr?cmd=login&id=123"
    for k, v in extract_features(sample).items():
        print(f"{k:28s}: {v}")