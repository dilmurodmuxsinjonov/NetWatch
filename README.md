# NetWatch — Phishing URL Detection (ML + Chrome Extension)

**NetWatch** is a real-time phishing URL detection system built with Machine Learning (Binary Classification), a FastAPI inference server, and a bilingual (**Uzbek / English**) Chrome Browser Extension (Manifest V3).

## Features
- **Machine Learning Pipeline (`ml/`):** Extracts 26 lexical and structural URL features and compares 4 classifiers (Logistic Regression, Random Forest, HistGradientBoosting, XGBoost).
- **Explainable Predictions (`backend/`):** FastAPI service returning `risk_score`, `risk_level` (`safe`, `suspicious`, `phishing`), and human-readable reasons in Uzbek and English.
- **Chrome Extension (`extension/`):** Automatically scans every visited page, updates the toolbar badge, and displays a Shadow DOM full-screen warning overlay when a phishing site is detected.
- **Jupyter Notebook (`notebooks/`):** Full exploratory data analysis (EDA), confusion matrices, ROC curves, and feature importance charts for presentation.

## Quick Start

### 1. Install Dependencies
```powershell
uv sync
```

### 2. Download Dataset & Train Models
```powershell
uv run python ml/download_data.py
uv run python ml/train.py
```

### 3. Run FastAPI Backend
```powershell
uv run uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

### 4. Load Chrome Extension
1. Open Chrome and navigate to `chrome://extensions`
2. Enable **Developer mode** (top right)
3. Click **Load unpacked** and select the `extension/` folder

### 5. Run Tests
```powershell
uv run pytest -v
```
