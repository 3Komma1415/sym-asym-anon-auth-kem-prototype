# Anonymous AKEM reference implementation

This directory implements the tagging mechanism and all three AKEM
constructions from the paper.

⚠️ Prototype Disclaimer
This code is intended solely for research and benchmarking. It is a proof of concept and has not been audited, is not hardened against side-channel attacks, and must not be used in production systems. Please use only in controlled, research, or testing environments.

The concrete building blocks are:

- PRF and variable-length OTP derivation: AES-256-CMAC in counter mode
- hashed-Diffie--Hellman KEM: X25519 with HKDF-SHA-256
- signatures: Ed25519
- hash and random-oracle-style dual PRG: SHA-256
- PSKs, derived keys, and encapsulated keys: 256 bits
- nonces: 256 bits

The construction mapping is:

- `tagging.py`: stateless `(nonce, PRF(key, (tag, nonce)))` tags and linear
  detection from the paper's tagging construction
- `akem_cfa_aua.py`: purely asymmetric CFA/AUA construction
- `akem_cfs_ausa.py`: CFS/AUSA with symmetric confidentiality and redundant
  authenticity
- `akem_cfsa_ausa.py`: fully redundant CFSA/AUSA construction
- `benchmark.py`: correctness-checked raw timing collection and plotting

## Run the benchmark

From the repository root:

```bash
python3 -m pip install -r implementation/requirements.txt
python3 implementation/benchmark.py
```

Python 3.10 or newer is required.

The default run uses 10 untimed warmups followed by 100 timed runs at 1, 4,
16, 64, and 256 keys.
To make a quicker run or change the range:

```bash
python3 implementation/benchmark.py \
  --key-counts 1,8,32,128 \
  --samples 10 \
  --warmups 2
```

Outputs are written to `implementation/results/`:

- `akem_cfa_aua_benchmark.csv` and `.png`
- `akem_cfs_ausa_benchmark.csv` and `.png`
- `akem_cfsa_ausa_benchmark.csv` and `.png`

Each construction CSV begins with five plot-ready summary rows containing the
arithmetic mean, sample standard deviation, and 95% confidence interval for
each key-set size. The underlying raw timings, exact correct-key
positions, and environment metadata follow in the same file. Each construction
figure combines encapsulation, decapsulation with key identification, and
trial-and-error decapsulation.

## Benchmark methodology

Key generation, the public-key hash directory, and the paper's one-time PSK
preprocessing algorithm are excluded from timed regions. For every key-set
size, the correct key is placed at positions stratified uniformly across the
key list, then the measurement order is shuffled deterministically. This
measures the expected search cost rather than selecting only the best or worst
case. The exact zero-based position and number of keys tested are retained in
the CSV.

The two PSK constructions use identical ciphertexts for both online strategies:

- **Trial-and-error** invokes the complete AKEM decapsulation for each PSK until
  authentication succeeds. In CFSA/AUSA this repeats X25519 decapsulation.
- **Tagging** performs the construction's fixed public-key work once, scans
  AES-256-CMAC tag evaluations, and completes the AKEM only for the detected
  PSK.

CFA/AUA has no PSK and therefore does not invoke the symmetric
`TaggingMechanism`. Instead, `build_sender_directory` precomputes the mapping
`H(pk) -> pk`. After KEM decapsulation unmasks `H(pk)`, the standard path uses
one expected-constant-time dictionary lookup and one signature verification.
Its **trial-and-error** baseline performs the same common KEM and OTP work once,
then tries Ed25519 verification keys in order until the signature succeeds.

Plots show the arithmetic mean over 100 runs on logarithmic time axes; the CSV
files additionally record sample standard deviations and 95% confidence
intervals. For CFA/AUA, the key-set size refers to anonymous sender public keys.
All timed results are decapsulated
and checked against the originally encapsulated key before files are emitted.
