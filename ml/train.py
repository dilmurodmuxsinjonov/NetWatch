"""Train, compare, evaluate, and export NetWatch phishing detection ML models.

Follows ML best practices:
- Stratified Train (70%) / Validation (15%) / Test (15%) split
- Compares 4 binary classifiers: Logistic Regression, Random Forest,
  HistGradientBoosting, and XGBoost
- Generates confusion matrix, ROC curve, model comparison, and feature importance charts
- Exports the best model artifact (models/netwatch_model.joblib) and metrics JSON
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import matplotlib
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from ml.features import FEATURE_NAMES, extract_url_features

matplotlib.use("Agg")

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_CSV = ROOT_DIR / "data" / "phishing_urls.csv"
MODELS_DIR = ROOT_DIR / "models"
REPORTS_DIR = ROOT_DIR / "reports"


def load_and_featurize(csv_path: Path) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.read_csv(csv_path)
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset=["url"]).reset_index(drop=True)
    feature_rows = [extract_url_features(u) for u in df["url"].astype(str)]
    X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    y = df["label"].astype(int)
    return X, y


def evaluate_predictions(y_true: pd.Series, y_pred: np.ndarray, y_proba: np.ndarray) -> dict[str, float]:
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_proba)), 4),
    }


def build_candidate_models(random_state: int = 42) -> dict[str, object]:
    return {
        "Logistic Regression": Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(max_iter=1000, C=1.0, random_state=random_state)),
            ]
        ),
        "Random Forest": RandomForestClassifier(
            n_estimators=250,
            max_depth=20,
            min_samples_split=4,
            n_jobs=-1,
            random_state=random_state,
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=250,
            learning_rate=0.08,
            max_depth=10,
            random_state=random_state,
        ),
        "XGBoost": XGBClassifier(
            n_estimators=250,
            max_depth=7,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            eval_metric="logloss",
            random_state=random_state,
            n_jobs=-1,
        ),
    }


def save_plots(
    results: dict[str, dict],
    roc_data: dict[str, tuple[np.ndarray, np.ndarray, float]],
    best_name: str,
    best_model: object,
    y_test: pd.Series,
    best_test_pred: np.ndarray,
) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="whitegrid", palette="deep")

    # 1. Model Comparison Bar Chart
    comp_df = pd.DataFrame(
        [
            {
                "Model": name,
                "Accuracy": m["test"]["accuracy"],
                "Precision": m["test"]["precision"],
                "Recall": m["test"]["recall"],
                "F1-Score": m["test"]["f1_score"],
                "ROC-AUC": m["test"]["roc_auc"],
            }
            for name, m in results.items()
        ]
    ).melt(id_vars="Model", var_name="Metric", value_name="Score")

    plt.figure(figsize=(10, 5.5))
    ax = sns.barplot(data=comp_df, x="Model", y="Score", hue="Metric")
    ax.set_ylim(0.75, 1.02)
    ax.set_title("NetWatch — Model Performance Comparison (Test Set)", fontsize=13, fontweight="bold")
    plt.xticks(rotation=10)
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(REPORTS_DIR / "model_comparison.png", dpi=160)
    plt.close()

    # 2. ROC Curves
    plt.figure(figsize=(8, 6))
    for name, (fpr, tpr, auc_val) in roc_data.items():
        plt.plot(fpr, tpr, lw=2, label=f"{name} (AUC = {auc_val:.4f})")
    plt.plot([0, 1], [0, 1], "k--", lw=1, alpha=0.6)
    plt.xlabel("False Positive Rate")
    plt.ylabel("True Positive Rate")
    plt.title("NetWatch — ROC Curves (Test Set)", fontsize=13, fontweight="bold")
    plt.legend(loc="lower right")
    plt.tight_layout()
    plt.savefig(REPORTS_DIR / "roc_curves.png", dpi=160)
    plt.close()

    # 3. Confusion Matrix for Best Model
    cm = confusion_matrix(y_test, best_test_pred)
    plt.figure(figsize=(6.5, 5.5))
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=["Safe (0)", "Phishing (1)"],
        yticklabels=["Safe (0)", "Phishing (1)"],
    )
    plt.xlabel("Predicted Label")
    plt.ylabel("True Label")
    plt.title(f"Confusion Matrix — {best_name} (Test Set)", fontsize=13, fontweight="bold")
    plt.tight_layout()
    plt.savefig(REPORTS_DIR / "confusion_matrix.png", dpi=160)
    plt.close()

    # 4. Feature Importance (if tree-based)
    importances = None
    if hasattr(best_model, "feature_importances_"):
        importances = best_model.feature_importances_
    elif hasattr(best_model, "named_steps") and hasattr(best_model.named_steps.get("clf"), "coef_"):
        importances = np.abs(best_model.named_steps["clf"].coef_[0])

    if importances is not None:
        imp_df = (
            pd.DataFrame({"Feature": FEATURE_NAMES, "Importance": importances})
            .sort_values("Importance", ascending=False)
            .head(15)
        )
        plt.figure(figsize=(9, 6))
        sns.barplot(data=imp_df, x="Importance", y="Feature", hue="Feature", legend=False, palette="viridis")
        plt.title(f"Top 15 Most Important URL Features — {best_name}", fontsize=13, fontweight="bold")
        plt.tight_layout()
        plt.savefig(REPORTS_DIR / "feature_importance.png", dpi=160)
        plt.close()


def train_pipeline() -> dict:
    if not DATA_CSV.exists():
        raise FileNotFoundError(f"Dataset not found at {DATA_CSV}. Run `uv run python ml/download_data.py` first.")

    print("Loading and extracting URL features...")
    X, y = load_and_featurize(DATA_CSV)
    print(f"Dataset shape: {X.shape} | Positive ratio: {y.mean():.3f}")

    # 70% Train, 15% Validation, 15% Test (Stratified)
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=0.30, stratify=y, random_state=42
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=0.50, stratify=y_temp, random_state=42
    )

    models = build_candidate_models(random_state=42)
    results: dict[str, dict] = {}
    roc_data: dict[str, tuple[np.ndarray, np.ndarray, float]] = {}

    best_name = ""
    best_val_score = -1.0
    best_model = None
    best_test_pred = None

    for name, model in models.items():
        print(f"\nTraining {name}...")
        model.fit(X_train, y_train)

        val_pred = model.predict(X_val)
        val_proba = model.predict_proba(X_val)[:, 1]
        val_metrics = evaluate_predictions(y_val, val_pred, val_proba)

        test_pred = model.predict(X_test)
        test_proba = model.predict_proba(X_test)[:, 1]
        test_metrics = evaluate_predictions(y_test, test_pred, test_proba)

        results[name] = {"validation": val_metrics, "test": test_metrics}
        fpr, tpr, _ = roc_curve(y_test, test_proba)
        roc_data[name] = (fpr, tpr, test_metrics["roc_auc"])

        print(f"  Val  -> F1: {val_metrics['f1_score']:.4f} | AUC: {val_metrics['roc_auc']:.4f} | Acc: {val_metrics['accuracy']:.4f}")
        print(f"  Test -> F1: {test_metrics['f1_score']:.4f} | AUC: {test_metrics['roc_auc']:.4f} | Acc: {test_metrics['accuracy']:.4f}")

        selection_score = (val_metrics["f1_score"] + val_metrics["roc_auc"]) / 2.0
        if selection_score > best_val_score:
            best_val_score = selection_score
            best_name = name
            best_model = model
            best_test_pred = test_pred

    assert best_model is not None and best_test_pred is not None
    print(f"\nBest Model Selected: {best_name}")
    print(classification_report(y_test, best_test_pred, target_names=["Safe (0)", "Phishing (1)"]))

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": best_model,
        "model_name": best_name,
        "feature_names": FEATURE_NAMES,
        "test_metrics": results[best_name]["test"],
    }
    model_path = MODELS_DIR / "netwatch_model.joblib"
    joblib.dump(artifact, model_path)

    summary = {
        "best_model": best_name,
        "dataset_size": int(len(X)),
        "train_size": int(len(X_train)),
        "val_size": int(len(X_val)),
        "test_size": int(len(X_test)),
        "feature_count": len(FEATURE_NAMES),
        "models": results,
    }
    metrics_path = MODELS_DIR / "metrics.json"
    metrics_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    save_plots(results, roc_data, best_name, best_model, y_test, best_test_pred)
    print(f"Saved model to {model_path}, metrics to {metrics_path}, and plots to {REPORTS_DIR}")
    return summary


if __name__ == "__main__":
    train_pipeline()
