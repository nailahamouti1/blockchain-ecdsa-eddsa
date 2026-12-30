import time
import statistics
import eddsa_scratch as eddsa

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

N = 20
MESSAGE = b"Transaction: Alice envoie 50 BTC a Bob"


def section(title):
    print()
    print("=" * 70)
    print(title)
    print("=" * 70)
    print()


def stats(times):
    ms = [t * 1000 for t in times]
    return (statistics.mean(ms), min(ms), max(ms), statistics.median(ms))

# SECTION A - EQUIVALENCE FONCTIONNELLE (RFC 8032 TEST 1)
section("SECTION A - EQUIVALENCE FONCTIONNELLE (RFC 8032 TEST 1)")

seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
pub_lib = sk.public_key().public_bytes_raw().hex()
sig_lib = sk.sign(b"").hex()

_, pub_scratch = eddsa.eddsa_cles_depuis_graine(seed_hex)
sig_scratch = eddsa.eddsa_signer(b"", seed_hex)

print("Cle publique (cryptography) :", pub_lib)
print("Cle publique (from scratch) :", pub_scratch)
print()
print("Signature (cryptography)    :", sig_lib)
print("Signature (from scratch)    :", sig_scratch)
print()
print(">>> Cle publique identique :", pub_lib == pub_scratch)
print(">>> Signature identique    :", sig_lib == sig_scratch)


# SECTION B - BENCHMARK EdDSA 
section("SECTION B - BENCHMARK EdDSA ")

t_keygen, t_sign, t_verify = [], [], []
for _ in range(N):
    t0 = time.perf_counter()
    priv, pub = eddsa.eddsa_generer_cles()
    t_keygen.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    sig = eddsa.eddsa_signer(MESSAGE, priv)
    t_sign.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    ok = eddsa.eddsa_verifier(MESSAGE, sig, pub)
    t_verify.append(time.perf_counter() - t0)
    assert ok

kg, sgn, ver = stats(t_keygen), stats(t_sign), stats(t_verify)
print(f"Gener. cle   : moy={kg[0]:.2f} ms | min={kg[1]:.2f} | max={kg[2]:.2f} | med={kg[3]:.2f}")
print(f"Signature    : moy={sgn[0]:.2f} ms | min={sgn[1]:.2f} | max={sgn[2]:.2f} | med={sgn[3]:.2f}")
print(f"Verification : moy={ver[0]:.2f} ms | min={ver[1]:.2f} | max={ver[2]:.2f} | med={ver[3]:.2f}")
print(f"\nNombre d'iterations : {N}")


# SECTION C - BENCHMARK Ed25519 VIA CRYPTOGRAPHY (OpenSSL C)
section("SECTION C - BENCHMARK Ed25519 VIA CRYPTOGRAPHY (OpenSSL C)")

t_keygen_lib, t_sign_lib, t_verify_lib = [], [], []
for _ in range(N):
    t0 = time.perf_counter()
    sk = Ed25519PrivateKey.generate()
    t_keygen_lib.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    sig_lib2 = sk.sign(MESSAGE)
    t_sign_lib.append(time.perf_counter() - t0)

    t0 = time.perf_counter()
    sk.public_key().verify(sig_lib2, MESSAGE)
    t_verify_lib.append(time.perf_counter() - t0)

kg, sgn, ver = stats(t_keygen_lib), stats(t_sign_lib), stats(t_verify_lib)
print(f"Gener. cle   : moy={kg[0]:.4f} ms | min={kg[1]:.4f} | max={kg[2]:.4f} | med={kg[3]:.4f}")
print(f"Signature    : moy={sgn[0]:.4f} ms | min={sgn[1]:.4f} | max={sgn[2]:.4f} | med={sgn[3]:.4f}")
print(f"Verification : moy={ver[0]:.4f} ms | min={ver[1]:.4f} | max={ver[2]:.4f} | med={ver[3]:.4f}")


# SECTION D - TAILLES DES CLES ET SIGNATURES 
section("SECTION D - TAILLES DES CLES ET SIGNATURES ")

priv_sc, pub_sc = eddsa.eddsa_generer_cles()
sig_sc = eddsa.eddsa_signer(MESSAGE, priv_sc)

print("EdDSA  :")
print(f"  Cle privee   : {len(bytes.fromhex(priv_sc))} octets")
print(f"  Cle publique : {len(bytes.fromhex(pub_sc))} octets")
print(f"  Signature    : {len(bytes.fromhex(sig_sc))} octets")

sk = Ed25519PrivateKey.generate()
pub_lib3 = sk.public_key().public_bytes_raw()
sig_lib3 = sk.sign(MESSAGE)

print("\nEdDSA (cryptography Ed25519) :")
print(f"  Cle publique : {len(pub_lib3)} octets")
print(f"  Signature    : {len(sig_lib3)} octets")

