# Anonymous AKEM — reference implementation

Proof-of-concept implementation and performance evaluation for:

> Benedikt Auerbach, Doreen Riepel, Paul Rösler, Lea Thiemt, and Julian Thomas.
> **Symmetric and Asymmetric Anonymous Authenticated KEM.**
> Advances in Cryptology — ASIACRYPT 2026.
> Full version: [IACR ePrint 2026/1926](https://eprint.iacr.org/2026/1926).

This repository is reference `[Tho26]` in the paper. It implements the tagging
mechanism of Section 4 and all three AKEM constructions of Section 5, and it
reproduces the performance evaluation of Section 6 / Figure 10.

> ⚠️ **Prototype disclaimer.** This code exists for research and benchmarking.
> It is a proof of concept: it has not been audited, it is not hardened against
> side-channel attacks, and it must not be used in production. Please use it
> only in controlled research or testing environments.

## Quick start

From the repository root:

```bash
python3 -m pip install -r requirements.txt
python3 benchmark.py
```

A full run takes **about 12 seconds** and writes CSV and PNG files to
`results/`. Every timed result is decapsulated and checked against the
originally encapsulated key before any file is written; if any check fails the
run aborts with a non-zero exit status and writes nothing.

## What maps to what in the paper

### Constructions

The paper names constructions `AK_CF-AU`, where `CF` lists the key material
protecting **c**on**f**identiality and anonymity, and `AU` the key material
protecting **au**thenticity (`a` = asymmetric, `s` = symmetric pre-shared key).
Source files spell the same parameters out as `cf<...>_au<...>`:

| Paper | Source file | Paper location | id in filenames / CSV | Configuration |
|---|---|---|---|---|
| `AK_a-a` | [`akem_cfa_aua.py`](akem_cfa_aua.py) | Section 5.1, **Figure 7** | `cfa_aua` | `CF = AU = a` — purely asymmetric |
| `AK_s-sa` | [`akem_cfs_ausa.py`](akem_cfs_ausa.py) | Section 5.2, **Figure 8** | `cfs_ausa` | `CF = s`, `AU = {s,a}` — symmetric signcryption, redundant authenticity |
| `AK_sa-sa` | [`akem_cfsa_ausa.py`](akem_cfsa_ausa.py) | Section 5.3, **Figure 9** | `cfsa_ausa` | `CF = AU = {s,a}` — full redundancy |
| Tagging Mechanism `T` | [`tagging.py`](tagging.py) | Section 4, **Figure 6** (right panel) | — | stateless PRF-based tagging and linear detection |

### Algorithms

The paper's procedure names map onto the module-level functions as follows.
All three construction modules expose the same surface.

| Paper | Function | Notes |
|---|---|---|
| `AK.gen` | `generate_key_pair()` | returns `(SecretKey, PublicKey)` |
| `AK.enc` | `encapsulate(...)` | returns `(key, Ciphertext)` |
| `AK.prec` | `precompute_psks(...)` | not present in `akem_cfa_aua.py`, which has no PSK |
| `AK.dec` | `decapsulate(...)` | the construction's real decapsulation |
| — | `decapsulate_trial(...)` | the trial-and-error baseline of Section 6; **not** a construction from the paper |
| — | `build_sender_directory(...)` | the `H(pk) -> pk` table of Figure 7 line 18 |
| `T.tag` | `TaggingMechanism.tag(...)` | `tagging.py` |
| `T.prec` | `TaggingMechanism.precompute(...)` | `tagging.py` |
| `T.det` | `TaggingMechanism.detect(...)` | `tagging.py` |

`decapsulate_trial` exists only to produce the comparison baseline plotted in
Figure 10. It is not part of any construction and carries no security claim.

### Experiments

| Paper | Artifact |
|---|---|
| Section 6, Figure 10 (a) | `results/*/akem_cfa_aua_benchmark.{csv,png}` |
| Section 6, Figure 10 (b) | `results/*/akem_cfs_ausa_benchmark.{csv,png}` |
| Section 6, Figure 10 (c) | `results/*/akem_cfsa_ausa_benchmark.{csv,png}` |
| Section 6, benchmark driver | [`benchmark.py`](benchmark.py) |

### What is *not* in this artifact

The artifact covers the constructions and the performance evaluation only.
It contains no machine-checked proofs and no code for the paper's theoretical
results: the security framework (Section 3), the tagging lower bound
(Section 7), the redundancy/combiner discussion (Section 8), Table 1, Table 2,
and all appendices are pen-and-paper and have no counterpart here.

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

All PRF inputs are serialised with a type-tagged, length-prefixed encoding
(`encode_parts` in `tagging.py`) so that distinct argument tuples cannot
collide, and every PRF use is domain-separated by a string label as in the
paper's figures.

## Platform and dependency versions

The results in Section 6 of the paper, and the committed reference run in
`results/reference/`, were produced on:

| | |
|---|---|
| Machine | Apple MacBook Air (`Mac14,2`), Apple M2, 24 GB unified memory |
| OS | macOS 26 (paper: 26.2; reference run: 26.6.1) |
| Python | 3.11.4 (**3.10 or newer required**) |
| `cryptography` | 48.0.0 (floor: 42.0) |
| `matplotlib` | 3.10.9 (floor: 3.8) |

`requirements.txt` declares the supported floors. `requirements-lock.txt` pins
the exact versions above if you want an identical environment:

```bash
python3 -m pip install -r requirements-lock.txt
```

There are no other dependencies; everything else is from the Python standard
library. The code is pure Python and platform-independent — only the absolute
timings are specific to the machine above.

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

The defaults are exactly the configuration reported in the paper. For a faster
smoke test:

```bash
python3 benchmark.py --key-counts 1,8,32 --samples 10 --warmups 2
```

This finishes in roughly a second and still exercises every code path,
including all correctness checks. It is the quickest way to confirm the
artifact works before committing to a full run.

## Interpreting the output

Each run writes two files per construction into the output directory:

- `akem_<construction>_benchmark.csv`
- `akem_<construction>_benchmark.png`

### The figures

Each PNG corresponds to one panel of Figure 10 and combines three series on
logarithmic axes:

- **Encapsulation** — flat in the number of keys.
- **Decapsulation with key identification** — hash-table lookup for `AK_a-a`,
  tagging for the two PSK constructions.
- **Decapsulation, trial-and-error** — the baseline, linear in the number of keys.

### The CSV

Each CSV begins with one **summary row per key-set size** (five rows with the
default `--key-counts`), identified by `row_type == "summary"`. These are the
plot-ready aggregates:

| Column | Meaning |
|---|---|
| `candidate_keys` | key-set size for this row |
| `group_runs` | number of timed runs aggregated (`--samples`) |
| `encapsulation_mean_ms` | mean encapsulation time |
| `identification_mean_ms` | mean decapsulation time using tagging / hash-table lookup |
| `trial_and_error_mean_ms` | mean decapsulation time using the trial-and-error baseline |
| `*_stdev_ms` | sample standard deviation for each of the three series |
| `*_ci95_ms` | half-width of the 95 % confidence interval for each series |

The summary rows are followed by the underlying **raw samples**
(`row_type == "raw"`), one row per timed operation, with `time_ns`, `time_ms`,
the zero-based `correct_key_index`, the number of `keys_tested`, and the
per-row `success` flag. Every row also repeats the environment metadata
(`platform`, `python_version`, `cryptography_version`, `kem`, `signature`,
`prf`, `timestamp_utc`), so a CSV is self-describing once detached from this
repository.

### Expected values

`results/reference/` holds a committed full run on the machine described above.
The headline comparison at 256 keys, against the values stated in Section 6 of
the paper:

| Construction | Trial-and-error | With identification | Speedup | Paper |
|---|---|---|---|---|
| `AK_a-a` | 23.84 ms | 0.404 ms | 59.1× | 0.39 ms → 0.41 ms across 1…256 keys |
| `AK_s-sa` | 5.47 ms | 0.723 ms | 7.6× | 5.49 ms → 0.72 ms, ≈ 7.6× |
| `AK_sa-sa` | 30.51 ms | 0.922 ms | 33.1× | 30.71 ms → 0.92 ms, ≈ 33× |

`benchmark.py` prints this comparison at the end of every run, so you can check
reproduction without opening any file.

**On run-to-run variance.** The absolute timings move by as much as a factor of
two on a fanless laptop under sustained load or thermal pressure, and will
differ on other hardware. The **speedup ratios** are far more stable — across
repeated runs on the reference machine they stayed within 7.5–9.1× for
`AK_s-sa` and 32.5–33.6× for `AK_sa-sa`, including runs whose absolute times
were twice the reference. When judging reproduction, compare the ratios and the
shapes of the curves (flat identification cost versus linear trial-and-error
cost), not the absolute milliseconds.

## Benchmark methodology

This mirrors the description in Section 6.

- **Excluded from timed regions:** key generation, construction of the
  public-key hash directory, and the one-time PSK preprocessing
  (`AK.prec`). These are setup costs a receiver pays once, not per ciphertext.
- **Key placement:** for each key-set size the correct key is placed at
  positions stratified uniformly across the key list, then the measurement
  order is shuffled deterministically from `--seed`. This measures the expected
  search cost rather than only the best or worst case. The exact position and
  the number of keys tested are retained per row in the CSV.
- **Ordering:** the two decapsulation strategies alternate in order between
  samples, so neither systematically benefits from cache state.
- **Timing:** `time.perf_counter_ns()`, with garbage collection disabled for
  the duration of the measurements.
- **Identical ciphertexts:** both online strategies for a given construction
  decapsulate the very same ciphertexts.

The two PSK constructions compare:

- **Trial-and-error** — run the complete AKEM decapsulation once per candidate
  PSK until authentication succeeds. In `AK_sa-sa` this repeats the X25519
  decapsulation every time, which is why its baseline is the most expensive.
- **Tagging** — do the construction's fixed public-key work once, scan
  AES-256-CMAC tag evaluations over the candidates, and complete the AKEM only
  for the detected PSK.

`AK_a-a` has no PSK and therefore never invokes `TaggingMechanism`. Instead
`build_sender_directory` precomputes `H(pk) -> pk`; after KEM decapsulation
unmasks `H(pk)`, identification is one expected-constant-time dictionary lookup
plus one signature verification. Its trial-and-error baseline performs the same
common KEM and one-time-pad work once, then tries Ed25519 verification keys in
order until a signature verifies.

## Source layout

```
.
├── tagging.py             Tagging Mechanism (Section 4, Figure 6) and the
│                          shared primitives: encode_parts, aes256_prf,
│                          hash_bytes, dual_prg, xor_bytes, split_exact
├── akem_cfa_aua.py        AK_a-a   (Section 5.1, Figure 7)
├── akem_cfs_ausa.py       AK_s-sa  (Section 5.2, Figure 8)
├── akem_cfsa_ausa.py      AK_sa-sa (Section 5.3, Figure 9)
├── benchmark.py           Benchmark driver, correctness checks, CSV + plots
│                          (Section 6, Figure 10)
├── requirements.txt       Dependency floors
├── requirements-lock.txt  Exact versions of the reference run
├── results/reference/     Committed reference run (see "Expected values")
└── LICENSE                Apache License 2.0
```

`tagging.py` has no dependency on the AKEM modules, so it can be reused on its
own. Each AKEM module depends only on `tagging.py` and `cryptography`, and the
three are independent of each other. `benchmark.py` is the only module that
imports `matplotlib`, so the constructions can be used in environments without
it.

Every construction module defines `__all__` and presents the same
surface (`generate_key_pair`, `encapsulate`, `decapsulate`, `decapsulate_trial`,
`build_sender_directory`, plus `precompute_psks` where a PSK exists), so one can
be substituted for another with minimal changes. Keys, ciphertexts and results
are frozen dataclasses; ciphertexts carry a four-byte construction label
(`CFA1`, `CFS1`, `CSA1`) in `to_bytes()` to keep the transcripts of different
constructions domain-separated.

### Extending the artifact

- **Swapping a primitive.** The concrete primitives are confined to
  `tagging.py` (`aes256_prf`, `hash_bytes`, `dual_prg`) and to the
  `_kem_encapsulate` / `_kem_decapsulate` helpers plus the `ed25519` calls in
  each AKEM module. A post-quantum KEM, for instance, needs changes only in
  those helpers — but note that `AK_sa-sa` relies on the KEM being `EXP-ANON`
  (Section 2.1), which the paper leaves open for post-quantum schemes.
- **A faster tagging mechanism.** Implement the `tag` / `precompute` / `detect`
  interface of `TaggingMechanism` and drop it into the two PSK constructions;
  `benchmark.py` will then measure it against the same trial-and-error baseline.
  Section 7 proves this cannot be improved asymptotically within the PRF-based
  class, so a faster mechanism must use more structured assumptions.
- **Adding a construction.** Add a module exposing the common surface, then add
  a `benchmark_*` function and an entry in the `("cfa_aua", "cfs_ausa",
  "cfsa_ausa")` tuples in `benchmark.py`.

## License

Released under the Apache License 2.0 — see [LICENSE](LICENSE). The artifact
contains no third-party code; `cryptography` and `matplotlib` are ordinary
dependencies and are not redistributed here.

## Use of generative AI

The implementation was written by the authors and subsequently polished with
the assistance of generative AI tools. The plotting code in `benchmark.py` was
produced with generative AI. All code was reviewed by the authors, and the
benchmark results reported in the paper and committed here were produced by
running this code.
