import csv
import random

random.seed(42)

LEGIT_DOMAINS = [
    "google.com", "amazon.com", "wikipedia.org", "github.com", "microsoft.com",
    "apple.com", "nytimes.com", "bbc.co.uk", "stackoverflow.com", "linkedin.com",
    "reddit.com", "spotify.com", "netflix.com", "dropbox.com", "adobe.com",
    "salesforce.com", "cloudflare.com", "mozilla.org", "python.org", "wordpress.com",
]

LEGIT_PATHS = [
    "/", "/about", "/products", "/blog/2024/update", "/help/account",
    "/search?q=weather", "/docs/api/v2", "/news/technology", "/user/settings",
    "/pricing", "/contact", "/careers",
]

PHISH_BRANDS = ["paypal", "apple", "amazon", "bankofamerica", "netflix", "microsoft", "chase", "wellsfargo"]
PHISH_WORDS = ["login", "verify", "secure", "update", "confirm", "account", "signin", "suspended", "webscr"]
PHISH_TLDS = [".tk", ".xyz", ".top", ".club", ".info", ".ru", ".cn", ".gq"]
SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "t.co"]


def random_hex(n):
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def make_legit_url():
    domain = random.choice(LEGIT_DOMAINS)
    path = random.choice(LEGIT_PATHS)
    return f"https://{domain}{path}"


def make_phishing_url():
    style = random.choice(["ip", "subdomain_spoof", "misspelled", "shortener", "long_query"])
    brand = random.choice(PHISH_BRANDS)
    word = random.choice(PHISH_WORDS)

    if style == "ip":
        ip = ".".join(str(random.randint(1, 255)) for _ in range(4))
        return f"http://{ip}/{brand}/{word}.php?id={random_hex(8)}"

    if style == "subdomain_spoof":
        tld = random.choice(PHISH_TLDS)
        return f"http://{brand}-{word}.{random_hex(6)}{tld}/{word}"

    if style == "misspelled":
        misspelled = brand.replace("o", "0").replace("a", "4")
        tld = random.choice(PHISH_TLDS)
        return f"http://{misspelled}{random.choice(['-secure','-support',''])}.com{tld}/{word}.html"

    if style == "shortener":
        shortener = random.choice(SHORTENERS)
        return f"http://{shortener}/{random_hex(7)}"

    tld = random.choice(PHISH_TLDS)
    return (f"http://{word}-{brand}.{random_hex(5)}{tld}/{word}.php?"
            f"user={random_hex(10)}&session={random_hex(16)}&redirect=1")


def build_dataset(n_per_class=500, out_path="data/urls.csv"):
    rows = []
    for _ in range(n_per_class):
        rows.append((make_legit_url(), 0))
    for _ in range(n_per_class):
        rows.append((make_phishing_url(), 1))
    random.shuffle(rows)

    with open(out_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    print(f"Wrote {len(rows)} rows ({n_per_class} legit / {n_per_class} phishing) to {out_path}")


if __name__ == "__main__":
    build_dataset()