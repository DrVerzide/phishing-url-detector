# phishing-url-detector

[![CI](https://github.com/DrVerzide/phishing-url-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/DrVerzide/phishing-url-detector/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A machine-learning classifier that flags **phishing URLs** using only lexical features of the URL string — no network requests to the suspicious site are ever made. Built with scikit-learn (RandomForest) as an end-to-end reproducible pipeline: dataset generation → feature extraction → training → prediction.

This project sits at the intersection of **cybersecurity and ML**: the features encode real-world phishing tradecraft (brand-in-subdomain, `@`-tricks, raw IP hosts, punycode homoglyphs, throwaway TLDs), and the model learns how they combine.

## Features extracted (16)

| Group | Features |
|-------|----------|
| Size | URL / hostname / path / query lengths |
| Structure | dots, hyphens, digits, special chars, subdomain count |
| Host signals | IP-address host, punycode (`xn--`), hostname Shannon entropy |
| Semantics | HTTPS scheme, `@` symbol trick, suspicious tokens (`login`, `verify`, `secure`…), abuse-prone TLDs (`.tk`, `.xyz`…) |

## Quickstart

```bash
git clone https://github.com/<your-user>/phishing-url-detector.git
cd phishing-url-detector
pip install -e ".[dev]"

# 1. Generate a reproducible synthetic dataset (2000 labeled URLs)
phishing-detector generate-data

# 2. Train + evaluate (prints precision/recall/F1, confusion matrix, feature importances)
phishing-detector train

# 3. Classify URLs
phishing-detector predict "http://paypal.verify-account.tk/login?token=x1"
phishing-detector predict "https://en.wikipedia.org/wiki/Phishing"
```

Example prediction:

```
http://paypal.verify-account.tk/login?token=x1
  verdict     : PHISHING
  phishing p  : 98.5%
```

The `predict` command exits with code `1` for phishing verdicts so it can be composed into shell pipelines and mail-gateway hooks.

## Why synthetic data?

The generator (`dataset.py`) mimics five real phishing URL archetypes (brand-as-subdomain, IP hosts, hyphenated typosquats, kit-generated random hosts, `@`-tricks) with a fixed seed, so the entire pipeline runs offline, is fully reproducible, and the repository never ships live malicious URLs. To train on real-world data, drop any CSV with `url,label` columns and point `--data` at it — good public sources are [PhishTank](https://phishtank.org/), [OpenPhish](https://openphish.com/) (phishing) and the [Tranco list](https://tranco-list.eu/) (legitimate).

## Design

```
src/phishing_detector/
├── features.py   # pure functions: URL string -> 16 numeric features
├── dataset.py    # seeded synthetic dataset generator
├── model.py      # train / evaluate / persist / predict (scikit-learn)
└── cli.py        # argparse subcommands: generate-data, train, predict
```

- Feature extraction is **pure and dependency-free**, so it is trivially unit-tested (see `tests/test_features.py`).
- The model layer keeps scikit-learn behind a small API (`train_from_csv`, `predict_url`), so swapping in gradient boosting or a neural net touches one file.
- Trained models and datasets are gitignored: they are build artifacts, regenerable with two commands.

## Running the tests

```bash
pytest
```

Includes an end-to-end test that trains on a small synthetic dataset and asserts ≥90% accuracy, plus save/load round-trip checks.

## Ethical note

This is a **defensive** tool for detecting phishing, e.g. in mail-gateway or SOC triage pipelines. It generates no traffic toward analyzed URLs and contains no real malicious links.

## License

MIT
