import hashlib
import secrets
from Crypto.point import point
from Crypto.ECoperations import addingPoint, scalarMultiply


class secp256k1:
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    a = 0
    b = 7
    Gx = 55066263022277343669578718895168534326250603453777594175500187360389116729240
    Gy = 32670510020758816978083085130507043184471273380659243275938904335757337482424
    n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


curve = secp256k1
G = point(curve.Gx, curve.Gy)


def hash_message(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def is_valid_public_key(Q):
    if Q.is_infinity():
        return False
    if not (0 <= Q.x < curve.p and 0 <= Q.y < curve.p):
        return False
    return (Q.y ** 2 - Q.x ** 3 - curve.a * Q.x - curve.b) % curve.p == 0


def key_generation():
    private_key = secrets.randbelow(curve.n - 1) + 1
    public_key = scalarMultiply(private_key, G, curve.p)
    return private_key, public_key


def signature_generation(private_key, message_hash):
    while True:
        k = secrets.randbelow(curve.n - 1) + 1
        R = scalarMultiply(k, G, curve.p)
        r = R.x % curve.n
        if r == 0:
            continue
        s = (pow(k, -1, curve.n) * (message_hash + r * private_key)) % curve.n
        if s != 0:
            return r, s


def signature_verification(public_key, message_hash, signature):
    r, s = signature
    if not (1 <= r < curve.n and 1 <= s < curve.n):
        return False
    if not is_valid_public_key(public_key):
        return False
    w = pow(s, -1, curve.n)
    u1 = (message_hash * w) % curve.n
    u2 = (r * w) % curve.n
    P = scalarMultiply(u1, G, curve.p)
    Q = scalarMultiply(u2, public_key, curve.p)
    R = addingPoint(P, Q, curve.p)
    if R.is_infinity():
        return False
    return R.x % curve.n == r



def _octets(message):
    return message.encode("utf-8") if isinstance(message, str) else message


def ecdsa_generer_cles():
    x, Q = key_generation()
    publique = bytes([2 + (Q.y & 1)]) + Q.x.to_bytes(32, "big")
    return x.to_bytes(32, "big").hex(), publique.hex()


def _decoder(cle_publique_hex):
    data = bytes.fromhex(cle_publique_hex)
    if len(data) != 33 or data[0] not in (2, 3):
        raise ValueError("clé publique mal formée")
    x, p = int.from_bytes(data[1:], "big"), curve.p
    y = pow((x ** 3 + curve.b) % p, (p + 1) // 4, p)
    if y & 1 != data[0] & 1:
        y = p - y
    return point(x, y)      # la validité est vérifiée par son code


def ecdsa_signer(message, cle_privee_hex):
    h = hash_message(_octets(message))
    r, s = signature_generation(int(cle_privee_hex, 16), h)
    return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def ecdsa_verifier(message, signature_hex, cle_publique_hex):
    try:
        sig = bytes.fromhex(signature_hex)
        if len(sig) != 64:
            return False
        signature = (int.from_bytes(sig[:32], "big"),
                     int.from_bytes(sig[32:], "big"))
        return signature_verification(
            _decoder(cle_publique_hex), hash_message(_octets(message)), signature)
    except (ValueError, TypeError):
        return False


if __name__ == "__main__":
    private_key, public_key = key_generation()
    h = hash_message(b"hello")
    signature = signature_generation(private_key, h)
    print("valid message  :", signature_verification(public_key, h, signature))
    print("altered message:", signature_verification(public_key, hash_message(b"hellO"), signature))
