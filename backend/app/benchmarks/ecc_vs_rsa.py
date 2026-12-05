"""
Modul Benchmark Kuantitatif: ECC NIST P-256 vs RSA-2048 vs RSA-3072.

Mengukur metrik nyata secara langsung menggunakan `time.perf_counter()` untuk:
1. Waktu rata-rata Key Generation (ms)
2. Waktu rata-rata Signing / Key Agreement ECDH (ms)
3. Waktu rata-rata Verification (ms)
4. Ukuran Public Key (DER & Raw byte) dan ukuran Signature (byte)
"""

import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from app.models.schemas import (
    BenchmarkAlgorithmResult,
    BenchmarkResponse,
    BenchmarkSummary,
)

# Payload standar pengujian tanda tangan digital
_SAMPLE_MESSAGE = b"CurveGuard benchmark payload: NIST P-256 vs RSA-2048 vs RSA-3072"


def _benchmark_ecc_p256(iterations: int) -> BenchmarkAlgorithmResult:
    """Menjalankan pengujian performa lengkap untuk kurva ECC NIST P-256 (secp256r1)."""
    # 1. Ukur waktu Key Generation (ECC P-256)
    t_keygen_start = time.perf_counter()
    last_priv = None
    for _ in range(iterations):
        last_priv = ec.generate_private_key(ec.SECP256R1())
    keygen_avg_ms = ((time.perf_counter() - t_keygen_start) * 1000.0) / iterations

    assert last_priv is not None
    last_pub = last_priv.public_key()
    peer_priv = ec.generate_private_key(ec.SECP256R1())
    peer_pub = peer_priv.public_key()

    # 2. Ukur waktu Signing (ECDSA-SHA256)
    t_sign_start = time.perf_counter()
    last_sig = b""
    for _ in range(iterations):
        last_sig = last_priv.sign(_SAMPLE_MESSAGE, ec.ECDSA(hashes.SHA256()))
    sign_avg_ms = ((time.perf_counter() - t_sign_start) * 1000.0) / iterations

    # 3. Ukur waktu Key Agreement (ECDH)
    t_ecdh_start = time.perf_counter()
    for _ in range(iterations):
        last_priv.exchange(ec.ECDH(), peer_pub)
    ecdh_avg_ms = ((time.perf_counter() - t_ecdh_start) * 1000.0) / iterations

    # 4. Ukur waktu Verification (ECDSA-SHA256)
    t_verify_start = time.perf_counter()
    for _ in range(iterations):
        last_pub.verify(last_sig, _SAMPLE_MESSAGE, ec.ECDSA(hashes.SHA256()))
    verify_avg_ms = ((time.perf_counter() - t_verify_start) * 1000.0) / iterations

    # 5. Hitung ukuran byte kunci publik (SPKI DER & X9.62 uncompressed) serta signature
    pub_der = last_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_raw = last_pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    return BenchmarkAlgorithmResult(
        algorithm="ECC P-256 (secp256r1)",
        security_level_bits=128,
        iterations=iterations,
        keygen_avg_ms=round(keygen_avg_ms, 4),
        sign_avg_ms=round(sign_avg_ms, 4),
        ecdh_avg_ms=round(ecdh_avg_ms, 4),
        verify_avg_ms=round(verify_avg_ms, 4),
        public_key_der_bytes=len(pub_der),
        public_key_raw_bytes=len(pub_raw),
        signature_bytes=len(last_sig),
    )


def _benchmark_rsa(key_size: int, security_bits: int, iterations: int) -> BenchmarkAlgorithmResult:
    """Menjalankan pengujian performa untuk RSA-2048 atau RSA-3072 (RSA-PSS-SHA256)."""
    pss_padding = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )

    # 1. Ukur waktu Key Generation RSA (bagian paling berat secara komputasi)
    t_keygen_start = time.perf_counter()
    last_priv = None
    for _ in range(iterations):
        last_priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    keygen_avg_ms = ((time.perf_counter() - t_keygen_start) * 1000.0) / iterations

    assert last_priv is not None
    last_pub = last_priv.public_key()

    # 2. Ukur waktu Signing RSA-PSS-SHA256
    t_sign_start = time.perf_counter()
    last_sig = b""
    for _ in range(iterations):
        last_sig = last_priv.sign(_SAMPLE_MESSAGE, pss_padding, hashes.SHA256())
    sign_avg_ms = ((time.perf_counter() - t_sign_start) * 1000.0) / iterations

    # 3. Ukur waktu Verification RSA-PSS-SHA256
    t_verify_start = time.perf_counter()
    for _ in range(iterations):
        last_pub.verify(last_sig, _SAMPLE_MESSAGE, pss_padding, hashes.SHA256())
    verify_avg_ms = ((time.perf_counter() - t_verify_start) * 1000.0) / iterations

    # 4. Hitung ukuran byte kunci publik (SPKI DER & modulus) serta signature
    pub_der = last_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_raw_bytes = key_size // 8

    return BenchmarkAlgorithmResult(
        algorithm=f"RSA-{key_size}",
        security_level_bits=security_bits,
        iterations=iterations,
        keygen_avg_ms=round(keygen_avg_ms, 4),
        sign_avg_ms=round(sign_avg_ms, 4),
        ecdh_avg_ms=None,
        verify_avg_ms=round(verify_avg_ms, 4),
        public_key_der_bytes=len(pub_der),
        public_key_raw_bytes=pub_raw_bytes,
        signature_bytes=len(last_sig),
    )


def run_ecc_vs_rsa_benchmark(iterations: int = 100) -> BenchmarkResponse:
    """
    Menjalankan benchmark langsung untuk ECC P-256, RSA-2048, dan RSA-3072
    lalu mengembalikan rata-rata waktu dan rasio efisiensi yang terukur.
    """
    t_total_start = time.perf_counter()

    p256_res = _benchmark_ecc_p256(iterations)
    rsa2048_res = _benchmark_rsa(2048, 112, iterations)
    rsa3072_res = _benchmark_rsa(3072, 128, iterations)

    total_elapsed_ms = round((time.perf_counter() - t_total_start) * 1000.0, 2)

    keygen_speedup = round(
        rsa3072_res.keygen_avg_ms / max(p256_res.keygen_avg_ms, 1e-6), 2
    )
    sign_speedup = round(
        rsa3072_res.sign_avg_ms / max(p256_res.sign_avg_ms, 1e-6), 2
    )
    pubkey_reduction = round(
        (1.0 - (p256_res.public_key_der_bytes / rsa3072_res.public_key_der_bytes)) * 100.0,
        1,
    )
    sig_reduction = round(
        (1.0 - (p256_res.signature_bytes / rsa3072_res.signature_bytes)) * 100.0,
        1,
    )

    return BenchmarkResponse(
        iterations=iterations,
        total_elapsed_ms=total_elapsed_ms,
        results=[p256_res, rsa2048_res, rsa3072_res],
        summary=BenchmarkSummary(
            keygen_speedup_vs_rsa3072=keygen_speedup,
            sign_speedup_vs_rsa3072=sign_speedup,
            pubkey_der_reduction_vs_rsa3072_pct=pubkey_reduction,
            signature_reduction_vs_rsa3072_pct=sig_reduction,
        ),
    )
