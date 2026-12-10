"""
Dedicated batch-issuance benchmark suite for q in {1, 10, 50, 100} credentials.

Benchmarks the three batch-dependent algorithms from Burmeister et al.
(Definition 3.1, Fig. 2, Fig. 5, Fig. 7) — ReqCreds, Issue, and FinCreds —
across four scheme configurations while keeping existing q = 1 unit suites intact:
  - sdjwtbc_ecdsa       : baseline sdjwtBC (ECDSA P-256 / ES256)
  - sdjwtbc_plus_ecdsa   : Phase 1 sdjwtBC+ (ECDSA P-256 / ES256)
  - sdjwtbc_plus_rsa2048 : Phase 2 sdjwtBC+ (RSA-FDH 2048-bit)
  - sdjwtbc_plus_rsa3072 : Phase 2 sdjwtBC+ (RSA-FDH 3072-bit, 128-bit parity)

To run and save with GC disabled (matches existing unit benchmarks):
    pytest tests/test_benchmark_batch_issuance.py \
      --benchmark-warmup=on \
      --benchmark-disable-gc \
      --benchmark-columns=mean,median,stddev,ops \
      --benchmark-group-by=func \
      --benchmark-sort=name \
      --benchmark-save=batch_issuance_nogc

To run and save with Python GC enabled (isolates GC pause impact across q):
    pytest tests/test_benchmark_batch_issuance.py \
      --benchmark-warmup=on \
      --benchmark-columns=mean,median,stddev,ops \
      --benchmark-group-by=func \
      --benchmark-sort=name \
      --benchmark-save=batch_issuance_gc

To compare GC-disabled vs. GC-enabled runs:
    pytest-benchmark compare <nogc_id> <gc_id> --group-by=func
"""

import gc
import tracemalloc
from typing import Any, Callable, Dict, List, Tuple

import pytest
from jwcrypto import jwk

from sd_jwt.common import SDObj
from sd_jwt.issuer import SDJWTIssuer
from sd_jwt.rsa_fdh import RSAFDHPrivateKey
from sd_jwt.sdjwtbc_plus import SDJWTBCPlusIssuer, SDJWTBCPlusUser
from sd_jwt.sdjwtbc_plus_rsa_fdh import (
    RSA_FDH_SIGN_ALG,
    SDJWTBCPlusRSAFDHIssuer,
    SDJWTBCPlusRSAFDHUser,
)
from sd_jwt.verifier import SDJWTVerifier

# n: maximum number of attributes per credential (|A| = 5 real + 5 decoy digests)
MAX_ATTRIBUTES = 10

# q: batch sizes evaluated (unit q=1 through realistic EUDI batch sizes up to q=100)
BATCH_SIZES = [1, 10, 50, 100]
MAX_BATCH_SIZE = max(BATCH_SIZES)

SCHEMES = [
    "sdjwtbc_ecdsa",
    "sdjwtbc_plus_ecdsa",
    "sdjwtbc_plus_rsa2048",
    "sdjwtbc_plus_rsa3072",
]

USER_CLAIMS = {
    SDObj("given_name"): "Julian",
    SDObj("family_name"): "Doe",
    SDObj("nationality"): "Danish",
    SDObj("birthdate"): "1990-01-01",
    SDObj("age_over_18"): True,
}
EXPECTED_VERIFIED_CLAIMS = {k.value: v for k, v in USER_CLAIMS.items()}

# Calibrated pedantic rounds for slow pure-Python RSA-FDH Issue batches
_SLOW_ISSUE_ROUNDS: Dict[Tuple[str, int], int] = {
    ("sdjwtbc_plus_rsa2048", 50): 10,
    ("sdjwtbc_plus_rsa2048", 100): 5,
    ("sdjwtbc_plus_rsa3072", 10): 10,
    ("sdjwtbc_plus_rsa3072", 50): 5,
    ("sdjwtbc_plus_rsa3072", 100): 5,
}


class _SDJWTBCIssuer(SDJWTIssuer):
    """Baseline sdjwtBC issuer padded with (n - |A|) decoy digests up to n."""

    def __init__(
        self,
        user_claims: dict,
        *args,
        max_attributes: int = MAX_ATTRIBUTES,
        **kwargs,
    ):
        num_real = sum(1 for k in user_claims if isinstance(k, SDObj))
        if max_attributes < num_real:
            raise ValueError(
                f"max_attributes ({max_attributes}) must be >= number of SD attributes ({num_real})"
            )
        num_decoys = max_attributes - num_real
        self.DECOY_MIN_ELEMENTS = num_decoys
        self.DECOY_MAX_ELEMENTS = num_decoys
        kwargs["add_decoy_claims"] = num_decoys > 0
        super().__init__(user_claims, *args, **kwargs)


def _batch_req_creds(
    wallet: SDJWTBCPlusUser,
    batch_size: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fig. 7 ReqCreds(ipk, A) over i in [q]: sample q * n fresh salts."""
    states: List[Dict[str, Any]] = []
    reqs: List[Dict[str, Any]] = []
    for _ in range(batch_size):
        st_i, req_i = wallet.req_creds(USER_CLAIMS, max_attributes=MAX_ATTRIBUTES)
        states.append(st_i)
        reqs.append(req_i)
    return states, reqs


def _batch_issue(
    scheme: str,
    fx: Dict[str, Any],
    batch_size: int,
) -> List[str]:
    """Fig. 2 / Fig. 5 / Fig. 7 Issue(isk, A, req) over i in [q]."""
    if scheme == "sdjwtbc_ecdsa":
        sk = fx["issuer_key"]
        return [
            _SDJWTBCIssuer(
                user_claims=USER_CLAIMS,
                issuer_keys=[sk],
                sign_alg="ES256",
                max_attributes=MAX_ATTRIBUTES,
            ).sd_jwt_issuance
            for _ in range(batch_size)
        ]

    reqs = fx["reqs"][:batch_size]
    sk = fx["issuer_key"]
    if scheme == "sdjwtbc_plus_ecdsa":
        return [
            SDJWTBCPlusIssuer(
                user_claims=USER_CLAIMS,
                req=req_i,
                issuer_keys=[sk],
                sign_alg="ES256",
            ).rsp
            for req_i in reqs
        ]

    return [
        SDJWTBCPlusRSAFDHIssuer(
            user_claims=USER_CLAIMS,
            req=req_i,
            issuer_keys=[sk],
            sign_alg=RSA_FDH_SIGN_ALG,
        ).rsp
        for req_i in reqs
    ]


def _batch_fin_creds(
    scheme: str,
    fx: Dict[str, Any],
    batch_size: int,
) -> List[Any]:
    """Fig. 2 / Fig. 5 / Fig. 7 FinCreds(st, rsp) over i in [q]."""
    rsp_slice = fx["rsp"][:batch_size]
    pk = fx["issuer_public_key"]

    if scheme == "sdjwtbc_ecdsa":
        cb_key = lambda iss, hdr: pk
        return [
            SDJWTVerifier(
                cred_i,
                cb_get_issuer_key=cb_key,
                expected_aud=None,
                expected_nonce=None,
            ).get_verified_payload()
            for cred_i in rsp_slice
        ]

    states_slice = fx["states"][:batch_size]
    if len(rsp_slice) != len(states_slice):
        raise ValueError("Batch response length mismatch in FinCreds")

    wallet = fx["wallet"]
    return [
        wallet.fin_creds(st_i, sig_i, pk)
        for st_i, sig_i in zip(states_slice, rsp_slice)
    ]


def _build_scheme_fixture(scheme: str) -> Dict[str, Any]:
    """Pre-compute KGen, ReqCreds, and Issue for MAX_BATCH_SIZE distinct credentials."""
    if scheme == "sdjwtbc_ecdsa":
        sk = jwk.JWK.generate(kty="EC", crv="P-256")
        pk = jwk.JWK(**sk.export(private_key=False, as_dict=True))
        fx: Dict[str, Any] = {
            "issuer_key": sk,
            "issuer_public_key": pk,
        }
        fx["rsp"] = _batch_issue(scheme, fx, MAX_BATCH_SIZE)
        return fx

    if scheme == "sdjwtbc_plus_ecdsa":
        sk = jwk.JWK.generate(kty="EC", crv="P-256")
        pk = jwk.JWK(**sk.export(private_key=False, as_dict=True))
        wallet: SDJWTBCPlusUser = SDJWTBCPlusUser(sign_alg="ES256")
    elif scheme in ("sdjwtbc_plus_rsa2048", "sdjwtbc_plus_rsa3072"):
        key_size = 2048 if scheme == "sdjwtbc_plus_rsa2048" else 3072
        sk = RSAFDHPrivateKey.generate(key_size=key_size)
        pk = sk.public_key()
        wallet = SDJWTBCPlusRSAFDHUser(sign_alg=RSA_FDH_SIGN_ALG)
    else:
        raise ValueError(f"Unknown scheme: {scheme}")

    states, reqs = _batch_req_creds(wallet, MAX_BATCH_SIZE)
    fx = {
        "issuer_key": sk,
        "issuer_public_key": pk,
        "wallet": wallet,
        "states": states,
        "reqs": reqs,
    }
    fx["rsp"] = _batch_issue(scheme, fx, MAX_BATCH_SIZE)
    return fx


def _record_memory_metrics(
    benchmark,
    scheme: str,
    batch_size: int,
    fn: Callable[[], Any],
) -> None:
    """Measure peak & retained Python heap allocations outside the timed loop."""
    gc.collect()
    tracemalloc.start()
    try:
        result = fn()
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    del result
    benchmark.extra_info["scheme"] = scheme
    benchmark.extra_info["batch_size"] = batch_size
    benchmark.extra_info["peak_memory_bytes"] = peak_bytes
    benchmark.extra_info["retained_memory_bytes"] = current_bytes


@pytest.fixture(scope="module")
def batch_fixture_cache() -> Dict[str, Dict[str, Any]]:
    """Lazy per-scheme fixture cache so filtered runs only initialize needed schemes."""
    cache: Dict[str, Dict[str, Any]] = {}
    return cache


def _get_scheme_fixture(
    cache: Dict[str, Dict[str, Any]],
    scheme: str,
) -> Dict[str, Any]:
    if scheme not in cache:
        cache[scheme] = _build_scheme_fixture(scheme)
    return cache[scheme]


@pytest.mark.parametrize("batch_size", BATCH_SIZES, ids=[f"q{q}" for q in BATCH_SIZES])
def test_benchmark_batch_req_creds(benchmark, batch_size):
    """
    ReqCreds(ipk, A) for sdjwtBC+ across batch size q (q * n fresh salts).
    Identical across ECDSA and RSA-FDH variants; sdjwtBC has no ReqCreds work.
    """
    wallet = SDJWTBCPlusUser(sign_alg="ES256")
    fn = lambda: _batch_req_creds(wallet, batch_size)

    states, reqs = benchmark(fn)
    assert len(states) == batch_size
    assert len(reqs) == batch_size
    assert len(reqs[0]["attr_salts"]) == len(USER_CLAIMS)
    assert len(reqs[0]["decoy_salts"]) == MAX_ATTRIBUTES - len(USER_CLAIMS)

    _record_memory_metrics(benchmark, "sdjwtbc_plus", batch_size, fn)


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("batch_size", BATCH_SIZES, ids=[f"q{q}" for q in BATCH_SIZES])
def test_benchmark_batch_issue(benchmark, batch_fixture_cache, scheme, batch_size):
    """Issue(isk, A, req) -> rsp across batch size q for all four scheme configurations."""
    fx = _get_scheme_fixture(batch_fixture_cache, scheme)
    fn = lambda: _batch_issue(scheme, fx, batch_size)

    rounds = _SLOW_ISSUE_ROUNDS.get((scheme, batch_size))
    if rounds is not None:
        rsp = benchmark.pedantic(fn, rounds=rounds, iterations=1, warmup_rounds=1)
    else:
        rsp = benchmark(fn)

    assert len(rsp) == batch_size
    if scheme in ("sdjwtbc_plus_rsa2048", "sdjwtbc_plus_rsa3072"):
        assert rsp == fx["rsp"][:batch_size]
    elif scheme == "sdjwtbc_plus_ecdsa":
        assert all(isinstance(sig, str) and "." not in sig for sig in rsp)
    else:
        assert all(isinstance(cred, str) and cred.endswith("~") for cred in rsp)

    _record_memory_metrics(benchmark, scheme, batch_size, fn)


@pytest.mark.parametrize("scheme", SCHEMES)
@pytest.mark.parametrize("batch_size", BATCH_SIZES, ids=[f"q{q}" for q in BATCH_SIZES])
def test_benchmark_batch_fin_creds(benchmark, batch_fixture_cache, scheme, batch_size):
    """FinCreds(st, rsp) -> cred across batch size q for all four scheme configurations."""
    fx = _get_scheme_fixture(batch_fixture_cache, scheme)
    fn = lambda: _batch_fin_creds(scheme, fx, batch_size)

    creds = benchmark(fn)
    assert len(creds) == batch_size
    if scheme == "sdjwtbc_ecdsa":
        assert creds[0] == EXPECTED_VERIFIED_CLAIMS
        assert creds[-1] == EXPECTED_VERIFIED_CLAIMS
    else:
        assert creds[0].endswith("~")
        assert creds[-1].endswith("~")

    _record_memory_metrics(benchmark, scheme, batch_size, fn)
