"""Model training and prediction."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from .features import FEATURE_NAMES, features_vector

DEFAULT_MODEL_PATH = Path("models/phishing_model.joblib")


@dataclass
class TrainingResult:
    model: RandomForestClassifier
    report: str
    confusion: list[list[int]]
    feature_importances: list[tuple[str, float]]


def _featurize(urls: pd.Series) -> pd.DataFrame:
    return pd.DataFrame(
        [features_vector(url) for url in urls], columns=FEATURE_NAMES
    )


def train_from_csv(
    csv_path: str | Path,
    test_size: float = 0.2,
    n_estimators: int = 200,
    seed: int = 42,
) -> TrainingResult:
    """Train a RandomForest on a CSV with columns url,label."""
    data = pd.read_csv(csv_path)
    features = _featurize(data["url"])
    labels = data["label"]

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=test_size, random_state=seed, stratify=labels
    )

    model = RandomForestClassifier(
        n_estimators=n_estimators, random_state=seed, n_jobs=-1
    )
    model.fit(x_train, y_train)

    predictions = model.predict(x_test)
    importances = sorted(
        zip(FEATURE_NAMES, model.feature_importances_),
        key=lambda pair: pair[1],
        reverse=True,
    )

    return TrainingResult(
        model=model,
        report=classification_report(
            y_test, predictions, target_names=["legitimate", "phishing"]
        ),
        confusion=confusion_matrix(y_test, predictions).tolist(),
        feature_importances=importances,
    )


def save_model(model: RandomForestClassifier, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)


def load_model(path: str | Path) -> RandomForestClassifier:
    return joblib.load(path)


def predict_url(model: RandomForestClassifier, url: str) -> tuple[int, float]:
    """Return (label, phishing_probability) for one URL."""
    frame = pd.DataFrame([features_vector(url)], columns=FEATURE_NAMES)
    label = int(model.predict(frame)[0])
    probability = float(model.predict_proba(frame)[0][1])
    return label, probability
