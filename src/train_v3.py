"""
Train Pipeline v3 for Malicious Link Defuser
- Domain-isolated evaluation via GroupKFold on root domain
- Time-based holdout test set (newest 20% of phishing attacks)
- SHAP TreeExplainer integration with per-URL signed contributions
- Saves models/rf_v3.joblib, models/v3_features.joblib, models/shap_explainer_v3.joblib,
  results_v3.json, and diagnostic figures.
"""
import os
import sys
import json
import time
import numpy as np
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import tldextract
import shap

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import (
    precision_score, recall_score, f1_score, roc_auc_score,
    confusion_matrix, roc_curve, auc
)

# Resolve paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)
sys.path.insert(0, BASE_DIR)

from extract_features import extract_features, parse_host

DATASET_PATH = os.path.join(PROJECT_ROOT, "data", "dataset_v3.csv")
MODELS_DIR = os.path.join(PROJECT_ROOT, "models")
FIGURES_DIR = os.path.join(PROJECT_ROOT, "figures")

MODEL_PATH = os.path.join(MODELS_DIR, "rf_v3.joblib")
FEATURES_PATH = os.path.join(MODELS_DIR, "v3_features.joblib")
EXPLAINER_PATH = os.path.join(MODELS_DIR, "shap_explainer_v3.joblib")
RESULTS_PATH = os.path.join(PROJECT_ROOT, "results_v3.json")

FEATURE_ORDER = [
    "qty_dot_url", "qty_hyphen_url", "qty_underline_url", "qty_slash_url",
    "qty_questionmark_url", "qty_equal_url", "qty_at_url", "qty_and_url",
    "qty_exclamation_url", "length_url", "qty_tld_url", "domain_length",
    "domain_in_ip", "qty_params", "email_in_url", "url_shortened"
]

FEATURE_DESCRIPTIONS = {
    "qty_dot_url": "Total count of periods in URL",
    "qty_hyphen_url": "Total count of hyphens in URL",
    "qty_underline_url": "Total count of underscores in URL",
    "qty_slash_url": "Total count of forward slashes in URL",
    "qty_questionmark_url": "Total count of question marks in URL",
    "qty_equal_url": "Total count of equal signs in URL",
    "qty_at_url": "Total count of @ symbols in URL",
    "qty_and_url": "Total count of & symbols in URL",
    "qty_exclamation_url": "Total count of exclamation marks in URL",
    "length_url": "Total character length of URL",
    "qty_tld_url": "Occurrences of recognized top-level domain extensions",
    "domain_length": "Character length of the target hostname",
    "domain_in_ip": "Direct numeric IP hostname evasion indicator",
    "qty_params": "Number of key-value query parameters",
    "email_in_url": "Embedded email address pattern indicator",
    "url_shortened": "Known URL shortening redirect service indicator",
}

_extractor = tldextract.TLDExtract(cache_dir=False, suffix_list_urls=(), include_psl_private_domains=True)


def get_root_domain(url: str) -> str:
    """Extracts the registered root domain for grouping."""
    _, host = parse_host(url)
    if not host:
        return "unknown"
    ext = _extractor(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    return host.lower()


def load_and_preprocess_dataset(csv_path: str = DATASET_PATH) -> pd.DataFrame:
    """Loads dataset_v3.csv and computes root domains for grouping."""
    if not os.path.exists(csv_path):
        raise FileNotFoundError(f"Dataset not found at {csv_path}. Run src/build_dataset.py first.")

    print(f"[*] Loading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)

    # Validate feature columns
    for f in FEATURE_ORDER:
        if f not in df.columns:
            raise ValueError(f"Missing required feature column: {f}")

    if "root_domain" not in df.columns:
        print("[*] Extracting root domains for GroupKFold domain isolation...")
        df["root_domain"] = df["url"].apply(get_root_domain)

    # Fill missing timestamps with current time if any
    if "collected_at" not in df.columns:
        df["collected_at"] = pd.Timestamp.now().isoformat()
    df["collected_at"] = df["collected_at"].fillna(pd.Timestamp.now().isoformat())

    print(f"[+] Loaded {len(df)} samples across {df['root_domain'].nunique()} unique root domains.")
    return df


def split_time_based_holdout(df: pd.DataFrame, holdout_phish_pct: float = 0.20):
    """
    Holds out the newest 20% of phishing URLs by collected_at as a time-based test set.
    Ensures domain isolation: domains in the test set never appear in the training set.
    """
    print(f"[*] Splitting time-based holdout test set (newest {int(holdout_phish_pct*100)}% phishing attacks)...")
    phish_df = df[df["label"] == 1].sort_values("collected_at", ascending=True)
    legit_df = df[df["label"] == 0]

    num_test_phish = int(len(phish_df) * holdout_phish_pct)
    if num_test_phish < 1:
        num_test_phish = max(1, int(len(phish_df) * 0.1))

    # Newest phishing URLs
    test_phish_df = phish_df.iloc[-num_test_phish:]
    test_phish_domains = set(test_phish_df["root_domain"].unique())

    # Hold out a corresponding proportion of legit domains for test set
    legit_domains = legit_df["root_domain"].unique()
    np.random.seed(42)
    num_test_legit_domains = int(len(legit_domains) * holdout_phish_pct)
    test_legit_domains = set(np.random.choice(legit_domains, size=num_test_legit_domains, replace=False))

    all_test_domains = test_phish_domains.union(test_legit_domains)

    # Assign split
    test_mask = df["root_domain"].isin(all_test_domains)
    train_df = df[~test_mask].copy()
    test_df = df[test_mask].copy()

    print(f"[+] Train set: {len(train_df):,} samples ({train_df['label'].value_counts().to_dict()}) across {train_df['root_domain'].nunique():,} domains")
    print(f"[+] Test set : {len(test_df):,} samples ({test_df['label'].value_counts().to_dict()}) across {test_df['root_domain'].nunique():,} domains")

    # Verify zero domain overlap
    overlap = set(train_df["root_domain"]).intersection(set(test_df["root_domain"]))
    assert len(overlap) == 0, f"Domain leak detected between train and test: {overlap}"
    return train_df, test_df


def run_grouped_cv(train_df: pd.DataFrame, n_splits: int = 5) -> dict:
    """Performs 5-fold grouped cross-validation on root domain."""
    print(f"\n[*] Running {n_splits}-fold Grouped Cross-Validation (by root domain)...")
    X = train_df[FEATURE_ORDER].values
    y = train_df["label"].values
    groups = train_df["root_domain"].values

    gkf = GroupKFold(n_splits=n_splits)

    precisions = []
    recalls = []
    f1s = []
    aucs = []

    fold = 1
    for train_idx, val_idx in gkf.split(X, y, groups=groups):
        X_tr, y_tr = X[train_idx], y[train_idx]
        X_va, y_va = X[val_idx], y[val_idx]

        rf = RandomForestClassifier(
            n_estimators=100,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
        rf.fit(X_tr, y_tr)

        preds = rf.predict(X_va)
        probas = rf.predict_proba(X_va)[:, 1]

        p = precision_score(y_va, preds, zero_division=0)
        r = recall_score(y_va, preds, zero_division=0)
        f = f1_score(y_va, preds, zero_division=0)
        try:
            a = roc_auc_score(y_va, probas)
        except ValueError:
            a = 0.5

        precisions.append(p)
        recalls.append(r)
        f1s.append(f)
        aucs.append(a)

        print(f"    Fold {fold}/{n_splits} -> Precision: {p*100:.2f}%, Recall: {r*100:.2f}%, F1: {f*100:.2f}%, AUC: {a*100:.2f}%")
        fold += 1

    cv_results = {
        "precision_mean": float(np.mean(precisions)),
        "precision_std": float(np.std(precisions)),
        "recall_mean": float(np.mean(recalls)),
        "recall_std": float(np.std(recalls)),
        "f1_mean": float(np.mean(f1s)),
        "f1_std": float(np.std(f1s)),
        "auc_mean": float(np.mean(aucs)),
        "auc_std": float(np.std(aucs)),
    }

    print("-" * 60)
    print(f"[+] 5-Fold Grouped CV Precision : {cv_results['precision_mean']*100:.2f}% ± {cv_results['precision_std']*100:.2f}%")
    print(f"[+] 5-Fold Grouped CV Recall    : {cv_results['recall_mean']*100:.2f}% ± {cv_results['recall_std']*100:.2f}%")
    print(f"[+] 5-Fold Grouped CV F1-Score  : {cv_results['f1_mean']*100:.2f}% ± {cv_results['f1_std']*100:.2f}%")
    print(f"[+] 5-Fold Grouped CV ROC-AUC   : {cv_results['auc_mean']*100:.2f}% ± {cv_results['auc_std']*100:.2f}%")
    print("-" * 60)
    return cv_results


def train_and_evaluate(train_df: pd.DataFrame, test_df: pd.DataFrame):
    """Trains final model on train_df, evaluates on test_df, computes SHAP explainer."""
    print("\n[*] Training final RandomForestClassifier (class_weight='balanced', n_estimators=100)...")
    X_train = train_df[FEATURE_ORDER]
    y_train = train_df["label"].values

    X_test = test_df[FEATURE_ORDER]
    y_test = test_df["label"].values

    model = RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    # Test evaluation
    preds = model.predict(X_test)
    probas = model.predict_proba(X_test)[:, 1]

    p = precision_score(y_test, preds, zero_division=0)
    r = recall_score(y_test, preds, zero_division=0)
    f = f1_score(y_test, preds, zero_division=0)
    try:
        a = roc_auc_score(y_test, probas)
    except ValueError:
        a = 0.5
    cm = confusion_matrix(y_test, preds).tolist()

    print("\n" + "=" * 60)
    print("TIME-BASED HOLDOUT TEST SET PERFORMANCE (HONEST EVALUATION)")
    print("=" * 60)
    print(f"Precision : {p*100:.2f}%")
    print(f"Recall    : {r*100:.2f}%")
    print(f"F1-Score  : {f*100:.2f}%")
    print(f"ROC-AUC   : {a*100:.2f}%")
    print(f"Confusion Matrix (TN, FP / FN, TP):\n{np.array(cm)}")
    print("=" * 60 + "\n")

    test_metrics = {
        "precision": float(p),
        "recall": float(r),
        "f1": float(f),
        "roc_auc": float(a),
        "confusion_matrix": cm,
        "test_samples": len(test_df),
        "test_legit": int((y_test == 0).sum()),
        "test_phish": int((y_test == 1).sum()),
    }

    # Initialize SHAP TreeExplainer
    print("[*] Initializing SHAP TreeExplainer...")
    explainer = shap.TreeExplainer(model)

    return model, explainer, test_metrics, probas


def generate_figures(model, explainer, X_test, y_test, probas, cm):
    """Generates and saves diagnostic figures: confusion matrix, ROC curve, SHAP summary."""
    os.makedirs(FIGURES_DIR, exist_ok=True)
    print("[*] Generating diagnostic evaluation figures...")

    # 1. Confusion Matrix
    plt.figure(figsize=(6, 5))
    cm_arr = np.array(cm)
    plt.imshow(cm_arr, interpolation="nearest", cmap=plt.cm.Blues)
    plt.title("Confusion Matrix - v3 Time-Based Test Set", fontsize=12, fontweight="bold")
    plt.colorbar()
    tick_marks = np.arange(2)
    plt.xticks(tick_marks, ["Legitimate (0)", "Phishing (1)"])
    plt.yticks(tick_marks, ["Legitimate (0)", "Phishing (1)"])

    thresh = cm_arr.max() / 2.0
    for i in range(cm_arr.shape[0]):
        for j in range(cm_arr.shape[1]):
            plt.text(j, i, format(cm_arr[i, j], "d"),
                     horizontalalignment="center",
                     color="white" if cm_arr[i, j] > thresh else "black",
                     fontweight="bold", fontsize=14)

    plt.ylabel("True Class")
    plt.xlabel("Predicted Class")
    plt.tight_layout()
    cm_path = os.path.join(FIGURES_DIR, "confusion_matrix_v3.png")
    plt.savefig(cm_path, dpi=200)
    plt.close()
    print(f"[+] Saved confusion matrix to {cm_path}")

    # 2. ROC Curve
    fpr, tpr, _ = roc_curve(y_test, probas)
    roc_auc = auc(fpr, tpr)

    plt.figure(figsize=(7, 5.5))
    plt.plot(fpr, tpr, color="#2563EB", lw=2.5, label=f"Random Forest v3 (AUC = {roc_auc:.3f})")
    plt.plot([0, 1], [0, 1], color="#9CA3AF", lw=1.5, linestyle="--", label="Chance Baseline")
    plt.xlim([0.0, 1.0])
    plt.ylim([0.0, 1.05])
    plt.xlabel("False Positive Rate", fontsize=11)
    plt.ylabel("True Positive Rate (Recall)", fontsize=11)
    plt.title("Receiver Operating Characteristic (ROC) - v3", fontsize=12, fontweight="bold")
    plt.legend(loc="lower right")
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    roc_path = os.path.join(FIGURES_DIR, "roc_curve_v3.png")
    plt.savefig(roc_path, dpi=200)
    plt.close()
    print(f"[+] Saved ROC curve to {roc_path}")

    # 3. SHAP Summary Plot
    try:
        sample_size = min(300, len(X_test))
        X_sample = X_test.sample(sample_size, random_state=42)
        sv = explainer.shap_values(X_sample)

        # For binary classification with shape (N, D, 2) or list of 2
        if isinstance(sv, list):
            phish_sv = sv[1]
        elif hasattr(sv, "shape") and len(sv.shape) == 3:
            phish_sv = sv[:, :, 1]
        else:
            phish_sv = sv

        plt.figure(figsize=(9, 6))
        shap.summary_plot(phish_sv, X_sample, show=False, max_display=12)
        plt.title("SHAP Feature Importance (Impact on Phishing Probability)", fontsize=12, fontweight="bold")
        plt.tight_layout()
        shap_path = os.path.join(FIGURES_DIR, "shap_summary_v3.png")
        plt.savefig(shap_path, dpi=200, bbox_inches="tight")
        plt.close()
        print(f"[+] Saved SHAP summary plot to {shap_path}")
    except Exception as e:
        print(f"[-] Could not generate SHAP summary plot: {e}")


def explain(url: str, model=None, explainer=None) -> dict:
    """
    Computes per-feature SHAP contributions for a given URL for the phishing class.
    Returns:
      - raw_ml_proba: float
      - base_value: float
      - contributions: list of {name, value, shap_value, direction, description} sorted by |shap_value|
    """
    if model is None:
        model = joblib.load(MODEL_PATH)
    if explainer is None:
        explainer = joblib.load(EXPLAINER_PATH)

    feats = extract_features(url)
    X = pd.DataFrame([[feats[f] for f in FEATURE_ORDER]], columns=FEATURE_ORDER)

    raw_proba = float(model.predict_proba(X)[0][1])

    # Compute SHAP values
    sv = explainer.shap_values(X)
    if isinstance(sv, list):
        phish_sv = sv[1][0]
    elif hasattr(sv, "shape") and len(sv.shape) == 3:
        phish_sv = sv[0, :, 1]
    else:
        phish_sv = sv[0]

    # Expected value (base value)
    base_val = explainer.expected_value
    if isinstance(base_val, (list, np.ndarray)):
        base_val = float(base_val[1]) if len(base_val) > 1 else float(base_val[0])
    else:
        base_val = float(base_val)

    contributions = []
    for i, f in enumerate(FEATURE_ORDER):
        shap_val = float(phish_sv[i])
        contributions.append({
            "name": f,
            "value": feats.get(f, 0),
            "shap_value": round(shap_val, 4),
            "direction": "phishing" if shap_val > 0 else "safe",
            "description": FEATURE_DESCRIPTIONS.get(f, ""),
        })

    # Sort by absolute SHAP contribution descending
    contributions.sort(key=lambda item: abs(item["shap_value"]), reverse=True)

    return {
        "url": url,
        "raw_ml_proba": raw_proba,
        "raw_ml_score": round(raw_proba * 100, 1),
        "base_value": round(base_val, 4),
        "contributions": contributions
    }


def main():
    start_time = time.time()
    os.makedirs(MODELS_DIR, exist_ok=True)
    os.makedirs(FIGURES_DIR, exist_ok=True)

    # 1. Load dataset
    df = load_and_preprocess_dataset()

    # 2. Time-based grouped holdout split
    train_df, test_df = split_time_based_holdout(df, holdout_phish_pct=0.20)

    # 3. 5-Fold Grouped Cross-Validation
    cv_metrics = run_grouped_cv(train_df, n_splits=5)

    # 4. Train final model & evaluate on test set
    model, explainer, test_metrics, probas = train_and_evaluate(train_df, test_df)

    # 5. Generate and save diagnostic figures
    generate_figures(
        model=model,
        explainer=explainer,
        X_test=test_df[FEATURE_ORDER],
        y_test=test_df["label"].values,
        probas=probas,
        cm=test_metrics["confusion_matrix"]
    )

    # 6. Save model and feature list
    print(f"[*] Saving model to {MODEL_PATH}...")
    joblib.dump(model, MODEL_PATH)

    print(f"[*] Saving feature order to {FEATURES_PATH}...")
    joblib.dump(FEATURE_ORDER, FEATURES_PATH)

    print(f"[*] Saving SHAP explainer to {EXPLAINER_PATH}...")
    joblib.dump(explainer, EXPLAINER_PATH)

    # 7. Feature importances
    importances = model.feature_importances_
    feat_imp = [
        {"feature": f, "importance": round(float(importances[i]), 4), "description": FEATURE_DESCRIPTIONS.get(f, "")}
        for i, f in enumerate(FEATURE_ORDER)
    ]
    feat_imp.sort(key=lambda x: x["importance"], reverse=True)

    results = {
        "model_name": "RandomForestClassifier_v3",
        "dataset": "Tranco + OpenPhish / PhishTank (dataset_v3.csv)",
        "samples_total": len(df),
        "samples_train": len(train_df),
        "samples_test": len(test_df),
        "features": FEATURE_ORDER,
        "grouped_cv_5fold": cv_metrics,
        "time_based_test": test_metrics,
        "feature_importances": feat_imp,
        "completed_at": pd.Timestamp.now().isoformat()
    }

    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"[+] Saved results to {RESULTS_PATH}")

    # 8. Test explain() function on YouTube benchmark URL
    print("\n[*] Testing explain() on YouTube test URL: https://www.youtube.com/watch?v=dQw4w9WgXcQ")
    yt_explanation = explain("https://www.youtube.com/watch?v=dQw4w9WgXcQ", model=model, explainer=explainer)
    print(f"    Raw ML probability: {yt_explanation['raw_ml_proba']*100:.1f}%")
    print(f"    Top 3 SHAP drivers :")
    for c in yt_explanation["contributions"][:3]:
        print(f"      - {c['name']} = {c['value']}: {c['shap_value']:+.4f} ({c['direction'].upper()})")

    print(f"\n[+] Training and evaluation v3 completed successfully in {time.time() - start_time:.1f}s")


if __name__ == "__main__":
    main()
