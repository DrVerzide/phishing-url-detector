"""Command-line interface: generate-data, train, predict."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .dataset import write_csv
from .model import (
    DEFAULT_MODEL_PATH,
    load_model,
    predict_url,
    save_model,
    train_from_csv,
)

DEFAULT_DATA_PATH = Path("data/dataset.csv")


def cmd_generate_data(args: argparse.Namespace) -> int:
    path = write_csv(args.output, n_samples=args.samples, seed=args.seed)
    print(f"Wrote {args.samples} labeled URLs to {path}")
    return 0


def cmd_train(args: argparse.Namespace) -> int:
    if not Path(args.data).is_file():
        print(
            f"Dataset not found: {args.data}\n"
            "Run 'phishing-detector generate-data' first.",
            file=sys.stderr,
        )
        return 2

    result = train_from_csv(args.data)
    save_model(result.model, args.model)

    print(result.report)
    print("Confusion matrix [rows=truth, cols=prediction]:")
    for row in result.confusion:
        print(f"  {row}")
    print("\nTop features by importance:")
    for name, importance in result.feature_importances[:8]:
        print(f"  {name:<24} {importance:.3f}")
    print(f"\nModel saved to {args.model}")
    return 0


def cmd_predict(args: argparse.Namespace) -> int:
    if not Path(args.model).is_file():
        print(
            f"Model not found: {args.model}\n"
            "Run 'phishing-detector train' first.",
            file=sys.stderr,
        )
        return 2

    model = load_model(args.model)
    label, probability = predict_url(model, args.url)
    verdict = "PHISHING" if label == 1 else "legitimate"
    print(f"{args.url}")
    print(f"  verdict     : {verdict}")
    print(f"  phishing p  : {probability:.1%}")
    return 1 if label == 1 else 0


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-detector",
        description="Detect phishing URLs with a lexical-feature ML classifier.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen = subparsers.add_parser(
        "generate-data", help="create a synthetic labeled dataset"
    )
    gen.add_argument("--output", type=Path, default=DEFAULT_DATA_PATH)
    gen.add_argument("--samples", type=int, default=2000)
    gen.add_argument("--seed", type=int, default=42)
    gen.set_defaults(func=cmd_generate_data)

    train = subparsers.add_parser("train", help="train and evaluate the model")
    train.add_argument("--data", type=Path, default=DEFAULT_DATA_PATH)
    train.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH)
    train.set_defaults(func=cmd_train)

    predict = subparsers.add_parser("predict", help="classify a URL")
    predict.add_argument("url")
    predict.add_argument("--model", type=Path, default=DEFAULT_MODEL_PATH)
    predict.set_defaults(func=cmd_predict)

    args = parser.parse_args(argv)
    return args.func(args)


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
