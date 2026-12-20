
import argparse
import random
import shutil
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Select the 200-file evaluation subset from OWASP BenchmarkPython."
    )
    parser.add_argument(
        "--source",
        type=Path,
        required=True,
        help="Path to BenchmarkPython/testcode containing BenchmarkTest*.py.",
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=BASE_DIR / "data" / "original",
        help="Destination directory (default: data/original).",
    )
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    source = args.source.expanduser().resolve()
    target = args.target.expanduser().resolve()
    if not source.is_dir():
        raise SystemExit(f"Source directory not found: {source}")

    all_files = sorted(path.name for path in source.glob("*.py"))
    if len(all_files) < args.count:
        raise SystemExit(
            f"Requested {args.count} files but only found {len(all_files)} in {source}"
        )

    target.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    sampled_files = rng.sample(all_files, args.count)

    for file_name in sampled_files:
        shutil.copy(source / file_name, target / file_name)

    print(f"Copied {len(sampled_files)} files from {source} to {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
