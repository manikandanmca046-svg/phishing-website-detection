import argparse
import csv
import os

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix, classification_report,
)

from features import extract_features, FEATURE_NAMES


def load_dataset(path):
    urls, labels = [], []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            urls.append(row["url"])
            labels.append(int(row["label"]))
    return urls, labels


def build_feature_matrix(urls):
    rows = [extract_features(u) for u in urls]
    X = np.array([[r[name] for name in FEATURE_NAMES] for r in rows], dtype=float)
    return X


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/urls.csv")
    parser.add_argument("--out", default="model/phishing_model.joblib")
    parser.add_argument("--test-size", type=float, default=0.2)
    args = parser.parse_args()

    if not os.path.exists(args.data):
        raise SystemExit(
            f"Dataset not found at {args.data}.\n"
            f"Run `python generate_sample_dataset.py` first for a demo dataset, "
            f"or point --data at a real CSV with 'url,label' columns."
        )

    print(f"Loading dataset from {args.data} ...")
    urls, labels = load_dataset(args.data)
    print(f"  {len(urls)} rows loaded ({sum(labels)} phishing / {len(labels) - sum(labels)} legitimate)")

    print("Extracting features ...")
    X = build_feature_matrix(urls)
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=args.test_size, random_state=42, stratify=y
    )

    print("Training RandomForestClassifier ...")
    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]

    print("\n=== Evaluation on held-out test set ===")
    print(f"Accuracy : {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred):.4f}")
    print(f"Recall   : {recall_score(y_test, y_pred):.4f}")
    print(f"F1 score : {f1_score(y_test, y_pred):.4f}")
    print(f"ROC AUC  : {roc_auc_score(y_test, y_proba):.4f}")
    print("\nConfusion matrix ([[TN, FP], [FN, TP]]):")
    print(confusion_matrix(y_test, y_pred))
    print("\nClassification report:")
    print(classification_report(y_test, y_pred, target_names=["legitimate", "phishing"]))

    importances = sorted(
        zip(FEATURE_NAMES, clf.feature_importances_), key=lambda x: -x[1]
    )
    print("Top 10 most important features:")
    for name, imp in importances[:10]:
        print(f"  {name:28s} {imp:.4f}")

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    joblib.dump({"model": clf, "feature_names": FEATURE_NAMES}, args.out)
    print(f"\nSaved trained model to {args.out}")


if __name__ == "__main__":
    main()