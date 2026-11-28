"""Export the reproducible decision splits and optionally fit a statistical baseline."""

import argparse
import json
from pathlib import Path

from backend.agents.system1_decision import System1TriageModel
from scripts.decision_corpus import load_grouped_splits


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("locals/data/grouped"))
    parser.add_argument("--statistical-model", type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for name, examples in load_grouped_splits().items():
        rows = []
        for example in examples:
            row = example.alert.model_dump(mode="json")
            row["metadata"].update({f"ground_truth_{key}": value for key, value in example.labels.items()})
            rows.append(row)
        path = args.output / f"{name}.json"
        path.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
        print(f"{len(rows)} {name} alerts in {path}")
    if args.statistical_model:
        model = System1TriageModel(str(args.statistical_model.resolve()))
        print(model.train_on_corpus((args.output / "train.json").resolve()))


if __name__ == "__main__":
    main()
