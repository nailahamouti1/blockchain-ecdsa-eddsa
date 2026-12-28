import hashlib
import hmac
from Crypto.point import point
from Crypto.ECoperations import scalarMultiply


class SECP256K1:
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    a = 0
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def bits2int(data, n):
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - n.bit_length()
    return value >> excess if excess > 0 else value


def rfc6979_candidates(private_key, digest, n, hashfunc):
    """Yields the successive k candidates of RFC 6979, section 3.2."""
    rlen = (n.bit_length() + 7) // 8
    seed = (private_key.to_bytes(rlen, "big")
            + (bits2int(digest, n) % n).to_bytes(rlen, "big"))
    hlen = hashfunc().digest_size
    mac = lambda key, data: hmac.new(key, data, hashfunc).digest()
    V, K = b"\x01" * hlen, b"\x00" * hlen
    for sep in (b"\x00", b"\x01"):
        K = mac(K, V + sep + seed)
        V = mac(K, V)
    while True:
        T = b""
        while len(T) < rlen:
            V = mac(K, V)
            T += V
        k = bits2int(T[:rlen], n)
        if 1 <= k < n:
            yield k
        K = mac(K, V + b"\x00")
        V = mac(K, V)


def signature_generation_rfc6979(private_key, message, curve=SECP256K1,
                                 hashfunc=hashlib.sha256):
    n = curve.n
    digest = hashfunc(message).digest()
    h = bits2int(digest, n)
    for k in rfc6979_candidates(private_key, digest, n, hashfunc):
        R = scalarMultiply(k, point(curve.Gx, curve.Gy), curve.p, curve.a)
        r = R.x % n
        s = (pow(k, -1, n) * (h + r * private_key)) % n
        if r and s:
            return r, s