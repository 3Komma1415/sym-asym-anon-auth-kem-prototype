# Anonymous AKEM - reference implementation

Proof-of-concept implementation and performance evaluation for:

> Benedikt Auerbach, Doreen Riepel, Paul Rösler, Lea Thiemt, and Julian Thomas.
> **Symmetric and Asymmetric Anonymous Authenticated KEM.**
> Advances in Cryptology - ASIACRYPT 2026.
> Full version: [IACR ePrint 2026/1926](https://eprint.iacr.org/2026/1926).

This repository is reference `[Tho26]` in the paper.
It implements the tagging mechanism of Section 4 and all three AKEM constructions of Section 5, and it reproduces the performance evaluation of Section 6 / Figure 10.

> [!TIP]
> **Artifact evaluation.** This artifact was evaluated by the [ASIACRYPT 2026 Artifact Evaluation Committee](https://asiacrypt.iacr.org/2026/artifacts.php) and received all three badges: **Artifacts Available**, **Artifacts Functional**, and **Artifacts Reproduced**!

> [!CAUTION]
> **Prototype disclaimer.** This code exists for research and benchmarking.
> It is a proof of concept: it has not been audited, it is not hardened against side-channel attacks, and it must not be used in production.
> Please use it only in controlled research or testing environments.

## Quick start

From the repository root, with **Python 3.10 to 3.12**:

```bash
python3 -m pip install -r requirements-lock.txt
python3 benchmark.py
```

`requirements-lock.txt` gives the exact versions of the reference run.
This does not directly work with Python 3.13 or newer, because `cryptography` 48.0.0 ships no wheels for those versions.
For newer Python, install the floors from `requirements.txt` instead (`python3 -m pip install -r requirements.txt`).
Note that the expected values below are specific to the pinned versions; see [Expected values](#expected-values).
Different version may lead to (slightly) different results.

## Overview

### Constructions

The paper names constructions `AK_CF-AU`, where `CF` lists the key material protecting **c**on**f**identiality and anonymity, and `AU` the key material protecting **au**thenticity (`a` = asymmetric, `s` = symmetric pre-shared key).
Source files use the full name:

| Paper | Source file | Paper location | id in filenames / CSV | Configuration |
|---|---|---|---|---|
| `AK_a-a` | [`akem_cfa_aua.py`](akem_cfa_aua.py) | Section 5.1, **Figure 7** | `cfa_aua` | `CF = AU = a` - purely asymmetric |
| `AK_s-sa` | [`akem_cfs_ausa.py`](akem_cfs_ausa.py) | Section 5.2, **Figure 8** | `cfs_ausa` | `CF = s`, `AU = {s,a}` - symmetric signcryption, redundant authenticity |
| `AK_sa-sa` | [`akem_cfsa_ausa.py`](akem_cfsa_ausa.py) | Section 5.3, **Figure 9** | `cfsa_ausa` | `CF = AU = {s,a}` - full redundancy |
| Tagging Mechanism `T` | [`tagging.py`](tagging.py) | Section 4, **Figure 6** (right panel) | - | stateless PRF-based tagging and linear detection |

### Algorithms

The paper's syntax maps as follows.

| Paper | Function | Notes |
|---|---|---|
| `AK.gen` | `generate_key_pair()` | returns `(SecretKey, PublicKey)` |
| `AK.enc` | `encapsulate(...)` | returns `(key, Ciphertext)` |
| `AK.prec` | `precompute_psks(...)` | not present in `akem_cfa_aua.py`, which has no PSK |
| `AK.dec` | `decapsulate(...)` | the construction's real decapsulation |
| - | `decapsulate_trial(...)` | the trial-and-error baseline of Section 6; **not** a construction from the paper |
| - | `build_sender_directory(...)` | the `H(pk) -> pk` table of Figure 7 line 18 |
| `T.tag` | `TaggingMechanism.tag(...)` | `tagging.py` |
| `T.prec` | `TaggingMechanism.precompute(...)` | `tagging.py` |
| `T.det` | `TaggingMechanism.detect(...)` | `tagging.py` |

Note: `decapsulate_trial` exists only to produce the comparison baseline plotted in Figure 10.
It is not part of any construction and carries no security claim.

### Experiments

| Paper | Artifact |
|---|---|
| Section 6, Figure 10 (a) | `results/*/akem_cfa_aua_benchmark.{csv,png}` |
| Section 6, Figure 10 (b) | `results/*/akem_cfs_ausa_benchmark.{csv,png}` |
| Section 6, Figure 10 (c) | `results/*/akem_cfsa_ausa_benchmark.{csv,png}` |
| Section 6, benchmark driver | [`benchmark.py`](benchmark.py) |

### What is *not* in this artifact

The artifact covers the constructions and the performance evaluation only.
It contains no machine-checked proofs and no code for the paper's theoretical results: the security framework (Section 3), the tagging lower bound (Section 7), the redundancy/combiner discussion (Section 8), Table 1, Table 2, and all appendices are pen-and-paper and have no counterpart here.

## Concrete instantiation

Matching Section 6 of the paper:

| Paper abstraction | Instantiation |
|---|---|
| PRF `F`, variable-length one-time-pad derivation | AES-256-CMAC in counter mode |
| KEM | X25519 with HKDF-SHA-256 |
| Signature scheme `SIG` | Ed25519 |
| Hash `H` and dual PRG `G_d` | SHA-256 |
| PSKs, derived keys, encapsulated keys | 256 bits |
| Nonces | 256 bits |

All PRF inputs are domain-separated as in the paper.

## Platform and dependency versions

The results in our paper and the given reference run results in `results/reference/`, were produced on:

| | |
|---|---|
| Machine | Apple MacBook Air (`Mac14,2`), Apple M2, 24 GB unified memory |
| OS | macOS 26 (paper: 26.2; reference run: 26.6.1) |
| Python | 3.11.4 (**3.10 or newer required**; 3.10 to 3.12 for `requirements-lock.txt`) |
| `cryptography` | 48.0.0 (floor: 42.0) |
| `matplotlib` | 3.10.9 (floor: 3.8) |

## Configuring the run

```bash
python3 benchmark.py --help
```

| Option | Default | Meaning |
|---|---|---|
| `--key-counts` | `1,4,16,64,256` | comma-separated candidate-key set sizes (the x-axis of Figure 10) |
| `--samples` | `100` | timed runs per data point |
| `--warmups` | `10` | untimed warm-up runs per data point |
| `--seed` | `20260811` | seed for correct-key placement and measurement order |
| `--output-dir` | `results/` | destination for CSV and PNG files |

For a faster smoke test run:

```bash
python3 benchmark.py --key-counts 1,8,32 --samples 10 --warmups 2
```

## Expected values

`results/reference/` contains a full reference run on the machine above, including the figures (one PNG per panel of Figure 10) and the CSVs, so you can directly compare your plots in `results/` against them.
At 256 keys we get:

| Construction | Trial-and-error | With identification | Speedup | Paper |
|---|---|---|---|---|
| `AK_a-a` | 23.84 ms | 0.404 ms | 59.1x | 0.39 ms -> 0.41 ms across 1...256 keys |
| `AK_s-sa` | 5.47 ms | 0.723 ms | 7.6x | 5.49 ms -> 0.72 ms, ~7.6x |
| `AK_sa-sa` | 30.51 ms | 0.922 ms | 33.1x | 30.71 ms -> 0.92 ms, ~33x |

`benchmark.py` prints this comparison at the end of every run.

Absolute timings may vary quite a bit (up to 2x on a fanless laptop under load) and of course across hardware.
The speedups are much more stable (7.5-9.1x for `AK_s-sa` and 32.5-33.6x for `AK_sa-sa` over repeated runs on our machine).
So compare the speedups and the shape of the curves, not the absolute milliseconds.

Note that the numbers above, including the ~33x for `AK_sa-sa`, are specific to the pinned versions in `requirements-lock.txt`.
With newer versions (e.g. Python 3.14 with `cryptography` 50.0.2), absolute times drop by a factor of 2 to 3 and the `AK_sa-sa` speedup goes down to about 19x.
The shape of the curves stays the same.

## Benchmark methodology

As in Section 6 of the paper:

- Key generation, building the public-key hash directory and the one-time PSK precomputation (`AK.prec`) are not timed.
- The correct key is placed at positions spread uniformly over the key list, so we measure the expected search cost (the position is stored per row in the CSV).
- Both decapsulation variants alternate, run on the very same ciphertexts, and are timed with `time.perf_counter_ns()` with garbage collection disabled.

For the PSK constructions, *trial-and-error* runs the full decapsulation for each candidate PSK until one works (for `AK_sa-sa` this includes the X25519 decapsulation each time, hence the expensive baseline).
*Tagging* does the public-key work once, scans the AES-256-CMAC tags over the candidates and only completes decapsulation for the detected PSK.

`AK_a-a` has no PSK, so instead of tagging it uses a precomputed `H(pk) -> pk` table: one dictionary lookup plus one signature verification.
Its trial-and-error baseline just tries the Ed25519 verification keys one by one.

## Source layout

```
.
|-- tagging.py             Tagging Mechanism (Section 4, Figure 6) and the
|                          shared primitives: encode_parts, aes256_prf,
|                          hash_bytes, dual_prg, xor_bytes, split_exact
|-- akem_cfa_aua.py        AK_a-a   (Section 5.1, Figure 7)
|-- akem_cfs_ausa.py       AK_s-sa  (Section 5.2, Figure 8)
|-- akem_cfsa_ausa.py      AK_sa-sa (Section 5.3, Figure 9)
|-- benchmark.py           Benchmark driver, correctness checks, CSV + plots
|                          (Section 6, Figure 10)
|-- requirements.txt       Dependency floors
|-- requirements-lock.txt  Exact versions of the reference run
|-- results/reference/     Committed reference run (see "Expected values")
`-- LICENSE                Apache License 2.0
```

The three AKEM modules only depend on `tagging.py` and `cryptography` and all expose the same functions, so you can swap one for another easily.
Only `benchmark.py` needs `matplotlib`.


## License

Released under the Apache License 2.0 - see [LICENSE](LICENSE).
The artifact contains no third-party code; `cryptography` and `matplotlib` are ordinary dependencies and are not redistributed here.

## Use of generative AI

The implementation was written by the authors and subsequently polished with the assistance of generative AI tools.
The plotting code in `benchmark.py` was produced with generative AI.
This README was drafted by the authors; generative AI helped polish the grammar and format the tables.
All code and tex was reviewed by the authors, and all benchmark results (paper and this document) were produced by running this code.
