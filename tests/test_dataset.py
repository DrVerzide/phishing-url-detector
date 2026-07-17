import csv

from phishing_detector.dataset import generate_dataset, write_csv


def test_generates_requested_size_and_balance():
    rows = generate_dataset(n_samples=200, seed=1)
    assert len(rows) == 200
    labels = [label for _, label in rows]
    assert labels.count(0) == 100
    assert labels.count(1) == 100


def test_deterministic_with_same_seed():
    assert generate_dataset(100, seed=7) == generate_dataset(100, seed=7)


def test_different_seeds_differ():
    assert generate_dataset(100, seed=1) != generate_dataset(100, seed=2)


def test_urls_are_parseable_strings():
    for url, label in generate_dataset(100, seed=3):
        assert url.startswith(("http://", "https://"))
        assert label in (0, 1)


def test_write_csv(tmp_path):
    out = write_csv(tmp_path / "data.csv", n_samples=50, seed=5)
    with open(out, newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == ["url", "label"]
    assert len(rows) == 51
