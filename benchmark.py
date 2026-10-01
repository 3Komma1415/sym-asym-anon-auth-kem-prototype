"""Encapsulation and decapsulation benchmarks for the three AKEM constructions.

Reproduces the performance evaluation in Section 6 and Figure 10 of the paper.
Writes one CSV and one PNG per construction; see README.md for the mapping from
these outputs to the figure panels and for how to interpret the CSV columns.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import gc
import math
import os
from pathlib import Path
import platform
import random
import statistics
import sys
import tempfile
import time
from typing import Any, Callable

os.environ.setdefault(
    "MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "anonymousakem-matplotlib")
)
os.environ.setdefault(
    "XDG_CACHE_HOME", str(Path(tempfile.gettempdir()) / "anonymousakem-cache")
)
Path(os.environ["MPLCONFIGDIR"]).mkdir(parents=True, exist_ok=True)
Path(os.environ["XDG_CACHE_HOME"]).mkdir(parents=True, exist_ok=True)

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import cryptography

try:  # Support both script and package execution.
    from . import akem_cfa_aua as cfa
    from . import akem_cfs_ausa as cfs
    from . import akem_cfsa_ausa as cfsa
except ImportError:  # pragma: no cover
    import akem_cfa_aua as cfa
    import akem_cfs_ausa as cfs
    import akem_cfsa_ausa as cfsa


ASSOCIATED_DATA = b"anonymous-akem benchmark v1"
CONSTRUCTION_LABELS = {
    "cfa_aua": "CFA/AUA",
    "cfs_ausa": "CFS/AUSA",
    "cfsa_ausa": "CFSA/AUSA",
}
@dataclass(frozen=True, slots=True)
class TimingRecord:
    timestamp_utc: str
    construction: str
    operation: str
    strategy: str
    candidate_keys: int
    sample: int
    correct_key_index: int
    keys_tested: int
    time_ns: int
    time_ms: float
    success: bool
    position_policy: str
    preprocessing_timed: bool
    kem: str
    signature: str
    prf: str
    python_version: str
    cryptography_version: str
    platform: str


def parse_key_counts(value: str) -> list[int]:
    try:
        counts = sorted({int(item.strip()) for item in value.split(",")})
    except ValueError as error:
        raise argparse.ArgumentTypeError("key counts must be comma-separated integers") from error
    if not counts or counts[0] < 1:
        raise argparse.ArgumentTypeError("every key count must be positive")
    return counts


def stratified_indices(count: int, samples: int, seed: int) -> list[int]:
    """Spread the correct key over the list, then randomize measurement order."""

    indices = [
        min(count - 1, ((2 * i + 1) * count) // (2 * samples))
        for i in range(samples)
    ]
    random.Random(seed).shuffle(indices)
    return indices


def timed(call: Callable[[], Any]) -> tuple[int, Any]:
    start = time.perf_counter_ns()
    result = call()
    elapsed = time.perf_counter_ns() - start
    return elapsed, result


def _metadata() -> dict[str, Any]:
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "position_policy": "stratified-uniform",
        "preprocessing_timed": False,
        "kem": "X25519+HKDF-SHA-256",
        "signature": "Ed25519",
        "prf": "AES-256-CMAC counter mode",
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "platform": platform.platform(),
    }


def add_record(
    records: list[TimingRecord],
    metadata: dict[str, Any],
    *,
    construction: str,
    operation: str,
    strategy: str,
    candidate_keys: int,
    sample: int,
    correct_key_index: int,
    elapsed: int,
    success: bool,
    keys_tested_override: int | None = None,
) -> None:
    records.append(
        TimingRecord(
            **metadata,
            construction=construction,
            operation=operation,
            strategy=strategy,
            candidate_keys=candidate_keys,
            sample=sample,
            correct_key_index=correct_key_index,
            keys_tested=(
                keys_tested_override
                if keys_tested_override is not None
                else (
                    0
                    if operation == "encapsulation"
                    else 1
                    if strategy == "standard"
                    else correct_key_index + 1
                )
            ),
            time_ns=elapsed,
            time_ms=elapsed / 1_000_000,
            success=success,
        )
    )


def benchmark_cfa(
    candidate_count: int,
    samples: int,
    warmups: int,
    seed: int,
    metadata: dict[str, Any],
) -> list[TimingRecord]:
    records: list[TimingRecord] = []
    receiver_secret, receiver_public = cfa.generate_key_pair()
    senders = [cfa.generate_key_pair() for _ in range(candidate_count)]
    sender_public_keys = [public for _, public in senders]
    sender_directory = cfa.build_sender_directory(sender_public_keys)
    indices = stratified_indices(candidate_count, samples, seed)

    decapsulation_inputs = []
    for target in indices:
        key, ciphertext = cfa.encapsulate(
            senders[target][0], receiver_public, ASSOCIATED_DATA
        )
        decapsulation_inputs.append((target, key, ciphertext))

    for i in range(warmups):
        target = indices[i % samples]
        _, warm_ciphertext = cfa.encapsulate(
            senders[target][0], receiver_public, ASSOCIATED_DATA
        )
        cfa.decapsulate(
            receiver_secret, sender_directory, ASSOCIATED_DATA, warm_ciphertext
        )
        cfa.decapsulate_trial(
            receiver_secret, sender_public_keys, ASSOCIATED_DATA, warm_ciphertext
        )

    for sample, target in enumerate(indices):
        elapsed, output = timed(
            lambda target=target: cfa.encapsulate(
                senders[target][0], receiver_public, ASSOCIATED_DATA
            )
        )
        add_record(
            records,
            metadata,
            construction="cfa_aua",
            operation="encapsulation",
            strategy="standard",
            candidate_keys=candidate_count,
            sample=sample,
            correct_key_index=target,
            elapsed=elapsed,
            success=len(output[0]) == 32,
        )

    for sample, (target, expected_key, ciphertext) in enumerate(decapsulation_inputs):
        methods = [
            (
                "hash-table",
                lambda ciphertext=ciphertext: cfa.decapsulate(
                    receiver_secret,
                    sender_directory,
                    ASSOCIATED_DATA,
                    ciphertext,
                ),
            ),
            (
                "trial-and-error",
                lambda ciphertext=ciphertext: cfa.decapsulate_trial(
                    receiver_secret,
                    sender_public_keys,
                    ASSOCIATED_DATA,
                    ciphertext,
                ),
            ),
        ]
        if sample % 2:
            methods.reverse()
        for strategy, method in methods:
            elapsed, result = timed(method)
            add_record(
                records,
                metadata,
                construction="cfa_aua",
                operation="decapsulation",
                strategy=strategy,
                candidate_keys=candidate_count,
                sample=sample,
                correct_key_index=target,
                elapsed=elapsed,
                success=result is not None and result.key == expected_key,
                keys_tested_override=(1 if strategy == "hash-table" else target + 1),
            )
    return records


def benchmark_cfs(
    candidate_count: int,
    samples: int,
    warmups: int,
    seed: int,
    metadata: dict[str, Any],
) -> list[TimingRecord]:
    records: list[TimingRecord] = []
    senders = [cfs.generate_key_pair() for _ in range(candidate_count)]
    psks = [os.urandom(32) for _ in range(candidate_count)]
    directory = cfs.build_sender_directory(public for _, public in senders)
    state = cfs.precompute_psks(psks)  # Explicitly outside all timed regions.
    indices = stratified_indices(candidate_count, samples, seed)

    decapsulation_inputs = []
    for target in indices:
        key, ciphertext = cfs.encapsulate(
            senders[target][0], psks[target], ASSOCIATED_DATA
        )
        decapsulation_inputs.append((target, key, ciphertext))

    for i in range(warmups):
        target, _, ciphertext = decapsulation_inputs[i % samples]
        cfs.encapsulate(senders[target][0], psks[target], ASSOCIATED_DATA)
        cfs.decapsulate(directory, state, ASSOCIATED_DATA, ciphertext)
        cfs.decapsulate_trial(directory, psks, ASSOCIATED_DATA, ciphertext)

    for sample, target in enumerate(indices):
        elapsed, output = timed(
            lambda target=target: cfs.encapsulate(
                senders[target][0], psks[target], ASSOCIATED_DATA
            )
        )
        add_record(
            records,
            metadata,
            construction="cfs_ausa",
            operation="encapsulation",
            strategy="standard",
            candidate_keys=candidate_count,
            sample=sample,
            correct_key_index=target,
            elapsed=elapsed,
            success=len(output[0]) == 32,
        )

    for sample, (target, expected_key, ciphertext) in enumerate(decapsulation_inputs):
        methods = [
            (
                "tagging",
                lambda ciphertext=ciphertext: cfs.decapsulate(
                    directory, state, ASSOCIATED_DATA, ciphertext
                ),
            ),
            (
                "trial-and-error",
                lambda ciphertext=ciphertext: cfs.decapsulate_trial(
                    directory, psks, ASSOCIATED_DATA, ciphertext
                ),
            ),
        ]
        if sample % 2:
            methods.reverse()
        for strategy, method in methods:
            elapsed, result = timed(method)
            add_record(
                records,
                metadata,
                construction="cfs_ausa",
                operation="decapsulation",
                strategy=strategy,
                candidate_keys=candidate_count,
                sample=sample,
                correct_key_index=target,
                elapsed=elapsed,
                success=result is not None and result.key == expected_key,
            )
    return records


def benchmark_cfsa(
    candidate_count: int,
    samples: int,
    warmups: int,
    seed: int,
    metadata: dict[str, Any],
) -> list[TimingRecord]:
    records: list[TimingRecord] = []
    receiver_secret, receiver_public = cfsa.generate_key_pair()
    senders = [cfsa.generate_key_pair() for _ in range(candidate_count)]
    psks = [os.urandom(32) for _ in range(candidate_count)]
    directory = cfsa.build_sender_directory(public for _, public in senders)
    state = cfsa.precompute_psks(psks)  # Explicitly outside all timed regions.
    indices = stratified_indices(candidate_count, samples, seed)

    decapsulation_inputs = []
    for target in indices:
        key, ciphertext = cfsa.encapsulate(
            senders[target][0], psks[target], receiver_public, ASSOCIATED_DATA
        )
        decapsulation_inputs.append((target, key, ciphertext))

    for i in range(warmups):
        target, _, ciphertext = decapsulation_inputs[i % samples]
        cfsa.encapsulate(
            senders[target][0], psks[target], receiver_public, ASSOCIATED_DATA
        )
        cfsa.decapsulate(
            receiver_secret, directory, state, ASSOCIATED_DATA, ciphertext
        )
        cfsa.decapsulate_trial(
            receiver_secret, directory, psks, ASSOCIATED_DATA, ciphertext
        )

    for sample, target in enumerate(indices):
        elapsed, output = timed(
            lambda target=target: cfsa.encapsulate(
                senders[target][0],
                psks[target],
                receiver_public,
                ASSOCIATED_DATA,
            )
        )
        add_record(
            records,
            metadata,
            construction="cfsa_ausa",
            operation="encapsulation",
            strategy="standard",
            candidate_keys=candidate_count,
            sample=sample,
            correct_key_index=target,
            elapsed=elapsed,
            success=len(output[0]) == 32,
        )

    for sample, (target, expected_key, ciphertext) in enumerate(decapsulation_inputs):
        methods = [
            (
                "tagging",
                lambda ciphertext=ciphertext: cfsa.decapsulate(
                    receiver_secret, directory, state, ASSOCIATED_DATA, ciphertext
                ),
            ),
            (
                "trial-and-error",
                lambda ciphertext=ciphertext: cfsa.decapsulate_trial(
                    receiver_secret, directory, psks, ASSOCIATED_DATA, ciphertext
                ),
            ),
        ]
        if sample % 2:
            methods.reverse()
        for strategy, method in methods:
            elapsed, result = timed(method)
            add_record(
                records,
                metadata,
                construction="cfsa_ausa",
                operation="decapsulation",
                strategy=strategy,
                candidate_keys=candidate_count,
                sample=sample,
                correct_key_index=target,
                elapsed=elapsed,
                success=result is not None and result.key == expected_key,
            )
    return records


GroupKey = tuple[str, str, str, int]
GroupSummary = tuple[int, float, float, float]


def summarize_groups(records: list[TimingRecord]) -> dict[GroupKey, GroupSummary]:
    groups: dict[GroupKey, list[float]] = {}
    for record in records:
        groups.setdefault(
            (
                record.construction,
                record.operation,
                record.strategy,
                record.candidate_keys,
            ),
            [],
        ).append(record.time_ms)
    summaries: dict[GroupKey, GroupSummary] = {}
    for key, values in groups.items():
        runs = len(values)
        mean = statistics.fmean(values)
        standard_deviation = statistics.stdev(values) if runs > 1 else 0.0
        ci95 = 1.96 * standard_deviation / math.sqrt(runs)
        summaries[key] = (runs, mean, standard_deviation, ci95)
    return summaries


def aggregate_construction(
    records: list[TimingRecord], construction: str
) -> dict[tuple[str, str], list[tuple[int, float, float, float]]]:
    series: dict[tuple[str, str], list[tuple[int, float, float, float]]] = {}
    for (
        group_construction,
        operation,
        strategy,
        candidate_count,
    ), (_, mean, _, ci95) in summarize_groups(records).items():
        if group_construction != construction:
            continue
        series.setdefault((operation, strategy), []).append(
            (candidate_count, mean, max(mean - ci95, 1e-12), mean + ci95)
        )
    for points in series.values():
        points.sort()
    return series


def _style_axes(ax: plt.Axes, key_counts: list[int], runs: int) -> None:
    if len(key_counts) > 1:
        ax.set_xscale("log", base=2)
    ax.set_xticks(key_counts, [str(count) for count in key_counts])
    ax.set_yscale("log")
    ax.grid(True, which="both", alpha=0.25)
    ax.set_xlabel("Number of keys")
    ax.set_ylabel(f"Mean time over {runs} runs (ms, log scale)")


def plot_construction(
    records: list[TimingRecord],
    construction: str,
    key_counts: list[int],
    runs: int,
    output_path: Path,
) -> None:
    series = aggregate_construction(records, construction)
    fig, ax = plt.subplots(figsize=(8.8, 5.5))
    styles = {
        ("encapsulation", "standard"): ("#15803d", "-", "o", "Encapsulation"),
        ("decapsulation", "standard"): ("#2563eb", "-", "s", "Decapsulation"),
        ("decapsulation", "tagging"): (
            "#2563eb",
            "-",
            "s",
            "Decapsulation — tagging mechanism",
        ),
        ("decapsulation", "hash-table"): (
            "#2563eb",
            "-",
            "s",
            "Decapsulation — hash-table lookup",
        ),
        ("decapsulation", "trial-and-error"): (
            "#dc2626",
            "-",
            "x",
            "Decapsulation — trial-and-error",
        ),
    }
    for series_key, points in sorted(series.items()):
        x = [point[0] for point in points]
        means = [point[1] for point in points]
        color, line_style, marker, label = styles[series_key]
        ax.plot(
            x,
            means,
            marker=marker,
            linestyle=line_style,
            linewidth=2,
            color=color,
            label=label,
        )
    _style_axes(ax, key_counts, runs)
    ax.set_title(f"{CONSTRUCTION_LABELS[construction]}: encapsulation and decapsulation")
    ax.legend(frameon=False, fontsize=9)
    fig.tight_layout()
    fig.savefig(output_path, dpi=220)
    plt.close(fig)


def write_construction_csv(
    records: list[TimingRecord], construction: str, output_path: Path
) -> None:
    """Write plot-ready summaries followed by the underlying raw samples."""

    summaries = summarize_groups(records)
    construction_records = [
        record for record in records if record.construction == construction
    ]
    if not construction_records:
        raise ValueError(f"no benchmark records for {construction}")
    metadata = construction_records[0]
    candidate_counts = sorted(
        {record.candidate_keys for record in construction_records}
    )
    fieldnames = list(TimingRecord.__dataclass_fields__) + [
        "row_type",
        "group_runs",
        "encapsulation_mean_ms",
        "identification_mean_ms",
        "trial_and_error_mean_ms",
        "encapsulation_stdev_ms",
        "identification_stdev_ms",
        "trial_and_error_stdev_ms",
        "encapsulation_ci95_ms",
        "identification_ci95_ms",
        "trial_and_error_ci95_ms",
    ]
    with output_path.open("w", newline="", encoding="utf-8") as output_file:
        writer = csv.DictWriter(
            output_file, fieldnames=fieldnames, lineterminator="\n"
        )
        writer.writeheader()
        for candidate_count in candidate_counts:
            encapsulation = summaries[
                (construction, "encapsulation", "standard", candidate_count)
            ]
            identification_strategy = (
                "hash-table" if construction == "cfa_aua" else "tagging"
            )
            identification = summaries[
                (
                    construction,
                    "decapsulation",
                    identification_strategy,
                    candidate_count,
                )
            ]
            trial_and_error = summaries[
                (
                    construction,
                    "decapsulation",
                    "trial-and-error",
                    candidate_count,
                )
            ]
            runs = {encapsulation[0], identification[0], trial_and_error[0]}
            if len(runs) != 1:
                raise ValueError("inconsistent run counts in benchmark groups")
            writer.writerow(
                {
                    "timestamp_utc": metadata.timestamp_utc,
                    "construction": construction,
                    "operation": "summary",
                    "strategy": "summary",
                    "candidate_keys": candidate_count,
                    "success": True,
                    "position_policy": metadata.position_policy,
                    "preprocessing_timed": metadata.preprocessing_timed,
                    "kem": metadata.kem,
                    "signature": metadata.signature,
                    "prf": metadata.prf,
                    "python_version": metadata.python_version,
                    "cryptography_version": metadata.cryptography_version,
                    "platform": metadata.platform,
                    "row_type": "summary",
                    "group_runs": encapsulation[0],
                    "encapsulation_mean_ms": encapsulation[1],
                    "identification_mean_ms": identification[1],
                    "trial_and_error_mean_ms": trial_and_error[1],
                    "encapsulation_stdev_ms": encapsulation[2],
                    "identification_stdev_ms": identification[2],
                    "trial_and_error_stdev_ms": trial_and_error[2],
                    "encapsulation_ci95_ms": encapsulation[3],
                    "identification_ci95_ms": identification[3],
                    "trial_and_error_ci95_ms": trial_and_error[3],
                }
            )
        for record in construction_records:
            row = asdict(record)
            row["row_type"] = "raw"
            writer.writerow(row)


def mean_for(
    records: list[TimingRecord], construction: str, strategy: str, key_count: int
) -> float:
    values = [
        record.time_ms
        for record in records
        if record.operation == "decapsulation"
        and record.construction == construction
        and record.strategy == strategy
        and record.candidate_keys == key_count
    ]
    return statistics.fmean(values)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--key-counts",
        type=parse_key_counts,
        default=parse_key_counts("1,4,16,64,256"),
        help="comma-separated candidate-key counts (default: 1,4,16,64,256)",
    )
    parser.add_argument(
        "--samples", type=int, default=100, help="timed runs per data point"
    )
    parser.add_argument(
        "--warmups", type=int, default=10, help="untimed warmups per data point"
    )
    parser.add_argument("--seed", type=int, default=20260811, help="key-position seed")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results",
        help="directory for CSV and PNG files",
    )
    args = parser.parse_args(argv)
    if args.samples < 1 or args.warmups < 0:
        parser.error("samples must be positive and warmups must be non-negative")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    metadata = _metadata()
    records: list[TimingRecord] = []

    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        for key_count in args.key_counts:
            print(f"Benchmarking {key_count} candidate key(s)...", flush=True)
            records.extend(
                benchmark_cfa(
                    key_count, args.samples, args.warmups, args.seed + key_count, metadata
                )
            )
            records.extend(
                benchmark_cfs(
                    key_count,
                    args.samples,
                    args.warmups,
                    args.seed + 10_000 + key_count,
                    metadata,
                )
            )
            records.extend(
                benchmark_cfsa(
                    key_count,
                    args.samples,
                    args.warmups,
                    args.seed + 20_000 + key_count,
                    metadata,
                )
            )
    finally:
        if gc_was_enabled:
            gc.enable()

    failures = [record for record in records if not record.success]
    if failures:
        print(f"Aborting: {len(failures)} correctness checks failed.", file=sys.stderr)
        return 1

    output_paths: list[Path] = []
    for construction in ("cfa_aua", "cfs_ausa", "cfsa_ausa"):
        csv_path = args.output_dir / f"akem_{construction}_benchmark.csv"
        plot_path = args.output_dir / f"akem_{construction}_benchmark.png"
        write_construction_csv(records, construction, csv_path)
        plot_construction(
            records, construction, args.key_counts, args.samples, plot_path
        )
        output_paths.extend((csv_path, plot_path))

    largest_count = max(args.key_counts)
    for output_path in output_paths:
        print(f"Wrote {output_path}")
    for construction in ("cfa_aua", "cfs_ausa", "cfsa_ausa"):
        trial = mean_for(records, construction, "trial-and-error", largest_count)
        identification_strategy = (
            "hash-table" if construction == "cfa_aua" else "tagging"
        )
        identified = mean_for(
            records, construction, identification_strategy, largest_count
        )
        strategy_label = (
            "hash-table lookup" if construction == "cfa_aua" else "tagging"
        )
        print(
            f"{CONSTRUCTION_LABELS[construction]} at {largest_count} keys: "
            f"{trial / identified:.2f}x mean decapsulation speedup with "
            f"{strategy_label} ({trial:.3f} ms -> {identified:.3f} ms)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())