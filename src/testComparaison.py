import time
import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature, decode_dss_signature
from Crypto.secp256k1 import *

ALG = ec.ECDSA(hashes.SHA256())
N = 100

def ref_verify(pub, msg, sig):
    try:
        pub.verify(encode_dss_signature(*sig), msg, ALG)
        return True
    except InvalidSignature:
        return False

res = [0, 0, 0, 0, 0]
for i in range(N):
    d, Q = key_generation()
    ref = ec.derive_private_key(d, ec.SECP256K1())
    pub = ref.public_key()
    nums = pub.public_numbers()
    msg = f"message {i}".encode()
    bad = msg + b"!"
    mine = signature_generation(d, hash_message(msg))
    theirs = decode_dss_signature(ref.sign(msg, ALG))
    res[0] += (nums.x, nums.y) == (Q.x, Q.y)
    res[1] += ref_verify(pub, msg, mine)
    res[2] += signature_verification(Q, hash_message(msg), theirs)
    res[3] += not ref_verify(pub, bad, mine)
    res[4] += not signature_verification(Q, hash_message(bad), theirs)

names = ["clé publique identique", "ma signature acceptée par la référence",
         "signature de référence acceptée par mon code",
         "référence rejette un message modifié", "mon code rejette un message modifié"]
print("cryptography", cryptography.__version__)
for n, v in zip(names, res):
    print(f"{n}: {v}/{N}")

def bench(f):
    t = time.perf_counter()
    for _ in range(N):
        f()
    return (time.perf_counter() - t) / N * 1000

msg = b"hello"
h = hash_message(msg)
d, Q = key_generation()
sig = signature_generation(d, h)
ref = ec.generate_private_key(ec.SECP256K1())
pub = ref.public_key()
rsig = ref.sign(msg, ALG)

for n, a, b in [
    ("génération de clés", key_generation, lambda: ec.generate_private_key(ec.SECP256K1())),
    ("signature", lambda: signature_generation(d, h), lambda: ref.sign(msg, ALG)),
    ("vérification", lambda: signature_verification(Q, h, sig), lambda: pub.verify(rsig, msg, ALG)),
]:
    x, y = bench(a), bench(b)
    print(f"{n}: mien {x:.3f} ms | ref {y:.3f} ms | x{x/y:.0f}")