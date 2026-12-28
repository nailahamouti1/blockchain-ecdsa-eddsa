import hashlib
import os


# cnst de Ed25519

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
# cnst de la courbe dedwards
d = -121665 * pow(121666, p - 2, p) % p
I = pow(2, (p - 1) // 4, p)

# point de base B 
By = 4 * pow(5, p - 2, p) % p
Bx = 15112221349535400772501151409588531511454012693041857206046113283949847762202
B = (Bx, By)


# armo sur la courbe 

def pt_add(P, Q):
    """Add de deux points sur la courbe Ed25519 """
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q

    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * 2 * d * T2 % p
    D = Z1 * 2 * Z2 % p
    E = (B - A) % p
    F = (D - C) % p
    G = (D + C) % p
    H = (B + A) % p

    return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)


def pt_double(P):
    """Doublement dun point """
    X1, Y1, Z1, T1 = P
    A = X1 * X1 % p
    B = Y1 * Y1 % p
    C = 2 * Z1 * Z1 % p
    H = (A + B) % p
    E = (H - (X1 + Y1) * (X1 + Y1)) % p
    G = (A - B) % p
    F = (C + G) % p
    return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)


def pt_mul(s, P):
    """mult scalaire """
    if s == 0:
        return (0, 1, 1, 0) 
    if len(P) == 2:
        x, y = P
        P = (x, y, 1, (x * y) % p)

    Q = (0, 1, 1, 0) 
    while s > 0:
        if s & 1:
            Q = pt_add(Q, P)
        P = pt_double(P)
        s >>= 1
    return Q



# encodag et decodage  32 octets


def point_encode(P):
    """Encode un point (X,Y,Z,T) en 32 octets"""
    X, Y, Z, T = P
    z_inv = pow(Z, p - 2, p)
    x = (X * z_inv) % p
    y = (Y * z_inv) % p

    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, 'little')


def point_decode(data):
    """Decode 32 octets en un point, exception si invalide"""
    if len(data) != 32:
        raise ValueError("Mauvaise taille de point")

    val = int.from_bytes(data, 'little')
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)

    if y >= p:
        raise ValueError("y >= p")

    y2 = (y * y) % p
    num = (y2 - 1) % p
    den = (d * y2 + 1) % p

    # verif que le denominateur nest pas nul
    if den == 0:
        raise ValueError("denominateur nul")

    # calcul de l inverse via le  thrm de fermat
    den_inv = pow(den, p - 2, p)
    x2 = (num * den_inv) % p

    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = (x * I) % p
    if (x * x - x2) % p != 0:
        raise ValueError("point non sur la courbe")

    if x == 0 and sign == 1:
        raise ValueError("point invalide")

    if (x & 1) != sign:
        x = p - x

    # verif de lequation de la courbe
    if (-x * x + y * y - 1 - d * x * x * y * y) % p != 0:
        raise ValueError("point non sur la courbe (equation complete)")

    return (x, y, 1, (x * y) % p)




def eddsa_generer_cles():
    """genere une paire de cles Ed25519 """
    seed = os.urandom(32)

    h = hashlib.sha512(seed).digest()

    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, 'little')

    # calc la cle publique 
    A = pt_mul(a, B)
    pub_bytes = point_encode(A)

    return seed.hex(), pub_bytes.hex()


def _message_en_bytes(message):
    """Convertit un message en bytes. Accepte str (UTF-8) ou bytes."""
    if isinstance(message, bytes):
        return message
    if isinstance(message, str):
        return message.encode('utf-8')
    raise TypeError("message doit etre str ou bytes")


def eddsa_signer(message, cle_privee_hex: str) -> str:
    """Signe un message avec EdDSA. Accepte str (UTF-8) ou bytes."""
    seed = bytes.fromhex(cle_privee_hex)
    h = hashlib.sha512(seed).digest()

    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, 'little')

    prefix = h[32:]

    A = pt_mul(a, B)
    A_bytes = point_encode(A)

    message_bytes = _message_en_bytes(message)
    r_hash = hashlib.sha512(prefix + message_bytes).digest()
    r = int.from_bytes(r_hash, 'little') % L

    R = pt_mul(r, B)
    R_bytes = point_encode(R)

    k_hash = hashlib.sha512(R_bytes + A_bytes + message_bytes).digest()
    k = int.from_bytes(k_hash, 'little') % L

    S = (r + k * a) % L
    S_bytes = S.to_bytes(32, 'little')

    return (R_bytes + S_bytes).hex()

def eddsa_verifier(message, signature_hex: str, cle_publique_hex: str) -> bool:
    """Verifie une signature EdDSA. Accepte str (UTF-8) ou bytes."""
    try:
        if len(signature_hex) != 128 or len(cle_publique_hex) != 64:
            return False

        sig_bytes = bytes.fromhex(signature_hex)
        A_bytes = bytes.fromhex(cle_publique_hex)

        R_bytes = sig_bytes[:32]
        S_bytes = sig_bytes[32:]

        S = int.from_bytes(S_bytes, 'little')
        if S >= L:
            return False

        A = point_decode(A_bytes)
        R = point_decode(R_bytes)

        message_bytes = _message_en_bytes(message)
        k_hash = hashlib.sha512(R_bytes + A_bytes + message_bytes).digest()
        k = int.from_bytes(k_hash, 'little') % L

        SB = pt_mul(S, B)
        kA = pt_mul(k, A)

        kA_neg = ((-kA[0]) % p, kA[1], kA[2], (-kA[3]) % p)

        R_calc = pt_add(SB, kA_neg)

        return point_encode(R_calc) == R_bytes

    except Exception:
        return False


def eddsa_cles_depuis_graine(seed_hex: str):
    """Derive (cle_privee_hex, cle_publique_hex) depuis une graine donnee.
    Utile pour les vecteurs de test RFC 8032."""
    seed = bytes.fromhex(seed_hex)
    h = hashlib.sha512(seed).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, 'little')
    A = pt_mul(a, B)
    return seed.hex(), point_encode(A).hex()


#test 
if __name__ == "__main__":
    print("--- TEST DE LA COUCHE EdDSA  ---")

    priv_hex, pub_hex = eddsa_generer_cles()
    print(f"Cle Privee (Hex) : {priv_hex}")
    print(f"Cle Publique (Hex) : {pub_hex}")

    msg = "Transaction: Alice envoie 50 BTC a Bob"
    signature_hex = eddsa_signer(msg, priv_hex)
    print(f"\nSignature (Hex) : {signature_hex}")

    print(f"\nVerification (message original) : {eddsa_verifier(msg, signature_hex, pub_hex)}")  # True
    print(f"Verification (message modifiÃ©) : {eddsa_verifier('Faux message', signature_hex, pub_hex)}")  # False
    print(f"Verification (signature corrompue) : {eddsa_verifier(msg, '00' * 64, pub_hex)}")