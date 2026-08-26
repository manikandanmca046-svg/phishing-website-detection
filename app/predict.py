import argparse
import joblib
import numpy as np

from features import extract_features


def load_model(path="model/phishing_model.joblib"):
    bundle = joblib.load(path)
    return bundle["model"], bundle["feature_names"]


def predict_url(url, model, feature_names):
    feats = extract_features(url)
    x = np.array([[feats[name] for name in feature_names]], dtype=float)
    proba = model.predict_proba(x)[0]
    label = model.predict(x)[0]
    return {
        "url": url,
        "prediction": "phishing" if label == 1 else "legitimate",
        "phishing_probability": round(float(proba[1]), 4),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("urls", nargs="+", help="One or more URLs to classify")
    parser.add_argument("--model", default="model/phishing_model.joblib")
    args = parser.parse_args()

    model, feature_names = load_model(args.model)

    for url in args.urls:
        result = predict_url(url, model, feature_names)
        flag = "⚠️  PHISHING" if result["prediction"] == "phishing" else "✅ legitimate"
        print(f"{flag}  ({result['phishing_probability']*100:.1f}% phishing)  →  {result['url']}")


if __name__ == "__main__":
    main()