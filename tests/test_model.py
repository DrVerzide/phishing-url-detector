import pytest

from phishing_detector.dataset import write_csv
from phishing_detector.model import (
    load_model,
    predict_url,
    save_model,
    train_from_csv,
)


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    """Train once on a small synthetic dataset shared by the module."""
    tmp = tmp_path_factory.mktemp("model")
    csv_path = write_csv(tmp / "data.csv", n_samples=400, seed=42)
    result = train_from_csv(csv_path, n_estimators=50)
    return result


def test_training_produces_usable_accuracy(trained):
    # Synthetic data is easily separable; anything below this indicates
    # a broken pipeline rather than a hard dataset.
    matrix = trained.confusion
    correct = matrix[0][0] + matrix[1][1]
    total = sum(sum(row) for row in matrix)
    assert correct / total >= 0.9


def test_feature_importances_sorted(trained):
    importances = [value for _, value in trained.feature_importances]
    assert importances == sorted(importances, reverse=True)


def test_predict_obvious_phishing(trained):
    label, probability = predict_url(
        trained.model,
        "http://paypal.verify-account-update.tk/login?token=abc123def456",
    )
    assert label == 1
    assert probability > 0.5


def test_predict_obvious_legit(trained):
    label, probability = predict_url(
        trained.model, "https://en.wikipedia.org/wiki/Phishing"
    )
    assert label == 0
    assert probability < 0.5


def test_save_and_load_roundtrip(trained, tmp_path):
    path = tmp_path / "model.joblib"
    save_model(trained.model, path)
    reloaded = load_model(path)
    url = "http://192.168.1.1/paypal/login.php?id=xyz"
    assert predict_url(reloaded, url) == predict_url(trained.model, url)
