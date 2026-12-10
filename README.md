# SD-JWT Python (`sdjwtBC` / `sdjwtBC+` Extension)

This repository is a fork of the [IETF SD-JWT Python reference implementation](https://github.com/openwallet-foundation-labs/sd-jwt-python), extended with the `sdjwtBC+` batch-issued credential construction (Phase 1 with ECDSA P-256 and Phase 2 with RFC 9381 RSA-FDH unique signatures) and reproducible micro- and batch-issuance benchmarks.

## Setup

To install this implementation, make sure that `python3` and `pip` (or `pip3`) are available on your system and run the following commands from the repository root:

```bash
# create a virtual environment to install the dependencies
python3 -m venv venv
source venv/bin/activate

# install this package (editable) and the benchmarking dependencies
pip install -e .
pip install pytest pytest-benchmark
```

This installs the `sd-jwt` package (`jwcrypto`, `cryptography`, `PyYAML`) along with `pytest` and `pytest-benchmark`.

If you want to run commands in a new shell, activate the virtual environment first:

```bash
source venv/bin/activate
```

## Created Files

### Implementation (`src/sd_jwt/`)

- [`src/sd_jwt/sdjwtbc_plus.py`](src/sd_jwt/sdjwtbc_plus.py) — Phase 1 `sdjwtBC+` construction over ECDSA P-256 (`ES256`): user-chosen salts, deterministic issuer hashing with alphanumeric digest ordering, and local payload/signature reconstruction and verification.
- [`src/sd_jwt/rsa_fdh.py`](src/sd_jwt/rsa_fdh.py) — RFC 9381 `RSA-FDH-VRF-SHA256` unique signature primitive.
- [`src/sd_jwt/sdjwtbc_plus_rsa_fdh.py`](src/sd_jwt/sdjwtbc_plus_rsa_fdh.py) — Phase 2 `sdjwtBC+` instantiation swapping ECDSA for RSA-FDH unique signatures.

### Benchmarks (`tests/`)

- [`tests/test_benchmark_sdjwtbc.py`](tests/test_benchmark_sdjwtbc.py) — Single-credential (`k = 1`, `n = 10` digests: 5 flat claims + 5 decoys) baseline `sdjwtBC` benchmarks using ECDSA P-256 (`ES256`).
- [`tests/test_benchmark_sdjwtbc_plus.py`](tests/test_benchmark_sdjwtbc_plus.py) — Single-credential (`k = 1`) Phase 1 `sdjwtBC+` benchmarks using ECDSA P-256 (`ES256`).
- [`tests/test_benchmark_sdjwtbc_plus_rsa_fdh.py`](tests/test_benchmark_sdjwtbc_plus_rsa_fdh.py) — Single-credential (`k = 1`) Phase 2 `sdjwtBC+` benchmarks using RSA-FDH (`2048`-bit and `3072`-bit keys).
- [`tests/test_benchmark_batch_issuance.py`](tests/test_benchmark_batch_issuance.py) — Batch-issuance benchmarks (`k ∈ {1, 10, 50, 100}`) evaluating `ReqCreds`, `Issue`, and `FinCreds` across all four configurations (`sdjwtbc_ecdsa`, `sdjwtbc_plus_ecdsa`, `sdjwtbc_plus_rsa2048`, `sdjwtbc_plus_rsa3072`).

## Running the Benchmarks

Make sure your virtual environment is active (`source venv/bin/activate`) before running any command below. Saved runs are written under `.benchmarks/`.

### 1. Baseline `sdjwtBC` (ECDSA P-256, `k = 1`)

```bash
pytest tests/test_benchmark_sdjwtbc.py \
  --benchmark-warmup=on \
  --benchmark-disable-gc \
  --benchmark-columns=mean,median,stddev,ops \
  --benchmark-sort=mean \
  --benchmark-save=baseline_sdjwtbc
```

### 2. Phase 1 `sdjwtBC+` (ECDSA P-256, `k = 1`)

```bash
pytest tests/test_benchmark_sdjwtbc_plus.py \
  --benchmark-warmup=on \
  --benchmark-disable-gc \
  --benchmark-columns=mean,median,stddev,ops \
  --benchmark-group-by=func \
  --benchmark-sort=mean \
  --benchmark-save=phase1_sdjwtbc_plus_ecdsa
```

### 3. Phase 2 `sdjwtBC+` (RSA-FDH 2048 & 3072, `k = 1`)

```bash
pytest tests/test_benchmark_sdjwtbc_plus_rsa_fdh.py \
  --benchmark-warmup=on \
  --benchmark-disable-gc \
  --benchmark-columns=mean,median,stddev,ops \
  --benchmark-group-by=func \
  --benchmark-sort=mean \
  --benchmark-save=phase2_sdjwtbc_plus_rsa_fdh
```

### 4. All Single-Credential Schemes Combined (`k = 1`)

Run all three single-credential suites together in a single comparison table:

```bash
pytest \
  tests/test_benchmark_sdjwtbc.py \
  tests/test_benchmark_sdjwtbc_plus.py \
  tests/test_benchmark_sdjwtbc_plus_rsa_fdh.py \
  --benchmark-warmup=on \
  --benchmark-disable-gc \
  --benchmark-columns=mean,median,stddev,ops \
  --benchmark-group-by=func \
  --benchmark-sort=mean \
  --benchmark-save=all_schemes
```

### 5. Batch Issuance (`k ∈ {1, 10, 50, 100}`)

```bash
pytest tests/test_benchmark_batch_issuance.py \
  --benchmark-warmup=on \
  --benchmark-disable-gc \
  --benchmark-columns=mean,median,stddev,ops \
  --benchmark-group-by=func \
  --benchmark-sort=name \
  --benchmark-save=batch_issuance_nogc
```
