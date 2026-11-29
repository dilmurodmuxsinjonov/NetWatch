"""Generate the NetWatch ML analysis Jupyter Notebook (notebooks/netwatch_analysis.ipynb)."""

from __future__ import annotations

from pathlib import Path

import nbformat as nbf


def create_notebook() -> Path:
    nb = nbf.v4.new_notebook()
    cells = [
        nbf.v4.new_markdown_cell(
            "# NetWatch — Fishing Havolalarni Aniqlash (Machine Learning Tahlil Hisoboti)\n\n"
            "**Mavzu:** Fishing havolalarni aniqlash (*Phishing URL Detection*)  \n"
            "**Vazifa turi:** Binar klassifikatsiya (`0 = Xavfsiz`, `1 = Fishing`)  \n"
            "**Maqsadli auditoriya:** Oddiy foydalanuvchilar (Chrome brauzer kengaytmasi orqali real vaqtda himoya)\n\n"
            "Ushbu notebookda NetWatch tizimining ma'lumotlar tahlili (EDA), 28 ta URL xususiyatlarini "
            "(*Feature Engineering*) yaratish, 4 ta ML modelini taqqoslash va eng yaxshi modelni baholash jarayoni keltirilgan."
        ),
        nbf.v4.new_code_cell(
            "import json\n"
            "import sys\n"
            "from pathlib import Path\n\n"
            "import matplotlib.pyplot as plt\n"
            "import numpy as np\n"
            "import pandas as pd\n"
            "import seaborn as sns\n"
            "from IPython.display import Image, display\n\n"
            "sys.path.insert(0, str(Path('..').resolve()))\n"
            "from ml.features import FEATURE_NAMES, extract_url_features\n\n"
            "sns.set_theme(style='whitegrid')\n"
            "df = pd.read_csv('../data/phishing_urls.csv')\n"
            "print(f'Dataset shape: {df.shape}')\n"
            "df.head(10)"
        ),
        nbf.v4.new_markdown_cell(
            "### 1. Ma'lumotlar Tuzilmasi va Sinflar Balansi (EDA)\n"
            "Dataset **10,000 ta real URL** dan iborat bo'lib, `Safe (0)` va `Phishing (1)` sinflari o'rtasida "
            "to'liq muvozanat (`50% / 50%`) saqlangan. Bu modelning biror sinfga og'ib ketishini "
            "(*class imbalance bias*) oldini oladi."
        ),
        nbf.v4.new_code_cell(
            "print('Missing values:')\n"
            "print(df.isnull().sum())\n"
            "print('\\nClass distribution:')\n"
            "print(df['label'].value_counts())\n\n"
            "X = pd.DataFrame([extract_url_features(u) for u in df['url']], columns=FEATURE_NAMES)\n"
            "X['label'] = df['label'].values\n"
            "X.describe().T[['mean', 'std', 'min', '50%', 'max']].head(12)"
        ),
        nbf.v4.new_markdown_cell(
            "### 2. Xususiyatlar Taqsimoti (Feature Engineering)\n"
            "Real vaqtda brauzer kengaytmasi 10–20 millisekundda qaror qabul qilishi kerakligi sababli, "
            "sekin WHOIS/DNS so'rovlariga bog'liq bo'lmagan **28 ta leksik va strukturaviy xususiyat** "
            "(URL uzunligi, Shannon entropiyasi, IP manzil, shubhali kalit so'zlar, brend taqlidi, punycode va h.k.) ajratib olindi."
        ),
        nbf.v4.new_code_cell(
            "fig, axes = plt.subplots(1, 3, figsize=(15, 4.2))\n"
            "for ax, col, title in zip(\n"
            "    axes,\n"
            "    ['url_length', 'url_entropy', 'suspicious_keyword_count'],\n"
            "    ['URL Length', 'URL Shannon Entropy', 'Suspicious Keyword Count'],\n"
            "):\n"
            "    sns.boxplot(data=X, x='label', y=col, ax=ax, showfliers=False)\n"
            "    ax.set_xticks([0, 1])\n"
            "    ax.set_xticklabels(['Safe (0)', 'Phishing (1)'])\n"
            "    ax.set_title(title)\n"
            "plt.tight_layout()\n"
            "plt.show()"
        ),
        nbf.v4.new_markdown_cell(
            "**Tahlil:** Fishing havolalari odatda uzunroq, yuqoriroq Shannon entropiyasiga (tasodifiy harf-raqamlar) "
            "ega va `login`, `verify`, `secure`, `account`, `update` kabi ijtimoiy muhandislik kalit so'zlarini ko'proq o'z ichiga oladi."
        ),
        nbf.v4.new_code_cell(
            "with open('../models/metrics.json', encoding='utf-8') as f:\n"
            "    metrics = json.load(f)\n\n"
            "rows = [{'Model': name, **vals['test']} for name, vals in metrics['models'].items()]\n"
            "pd.DataFrame(rows).sort_values('roc_auc', ascending=False)"
        ),
        nbf.v4.new_markdown_cell(
            "### 3. Modellarni Taqqoslash, ROC Egri Chiziqlari va Confusion Matrix\n"
            "4 xil model (`Logistic Regression`, `Random Forest`, `HistGradientBoosting`, `XGBoost`) "
            "stratifikatsiyalangan **70% Train / 15% Validation / 15% Test** bo'linishida sinovdan o'tkazildi. "
            "Chiziqli bazaviy model (`Logistic Regression`, AUC=0.90) ga nisbatan daraxtga asoslangan ansambl modellar "
            "(`XGBoost`, `HistGradientBoosting`, `Random Forest`) ~9% yuqori aniqlik va `0.96+` ROC-AUC ko'rsatdi."
        ),
        nbf.v4.new_code_cell(
            "for img_name in ['model_comparison.png', 'roc_curves.png', 'confusion_matrix.png', 'feature_importance.png']:\n"
            "    path = Path('../reports') / img_name\n"
            "    if path.exists():\n"
            "        print(f'=== {img_name} ===')\n"
            "        display(Image(filename=str(path)))"
        ),
        nbf.v4.new_markdown_cell(
            "### 4. Yakuniy Xulosa\n"
            "- **NetWatch** tizimi uchun **XGBoost** modeli validation bosqichida eng yuqori umumiy ko'rsatkich "
            "(Val AUC `0.9773`) bilan tanlandi va Test to'plamida **90.13% Accuracy**, **0.9012 F1-Score** va **0.9626 ROC-AUC** natija qayd etdi.\n"
            "- Model `models/netwatch_model.joblib` fayliga saqlanib, **FastAPI** serveri orqali **Chrome Brauzer Kengaytmasi (Manifest V3)** ga ulandi.\n"
            "- Har bir bashorat nafaqat `risk_score`, balki foydalanuvchiga tushunarli O'zbek va Ingliz tillaridagi sabablar (*Explainable AI signals*) bilan birga qaytariladi."
        ),
    ]

    nb["cells"] = cells
    nb["metadata"]["kernelspec"] = {
        "display_name": "Python 3",
        "language": "python",
        "name": "python3",
    }

    out_path = Path(__file__).resolve().parent.parent / "notebooks" / "netwatch_analysis.ipynb"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    nbf.write(nb, out_path)
    print(f"Created {out_path}")
    return out_path


if __name__ == "__main__":
    create_notebook()
