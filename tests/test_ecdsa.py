from ecdsa_scratch import curve, G, key_generation, hash_message, signature_generation, signature_verification
from Crypto.point import point, INFINITY
from Crypto.ECoperations import addingPoint, scalarMultiply

def check(nom, obtenu, attendu):
    print(f"{'OK   ' if obtenu == attendu else 'ECHEC'} | {nom} | attendu={attendu} | obtenu={obtenu}")

d, Q = key_generation()
h = hash_message(b"hello")
r, s = sig = signature_generation(d, h)
verif = signature_verification

check("1 signature valide", verif(Q, h, sig), True)
check("2 message modifié", verif(Q, hash_message(b"hellO"), sig), False)
check("3 n*G = infini", scalarMultiply(curve.n, G, curve.p).is_infinity(), True)
check("4 G+G = 2G", addingPoint(G, G, curve.p) == scalarMultiply(2, G, curve.p), True)
check("5 abscisse de 2G", scalarMultiply(2, G, curve.p).x == 0xC6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5, True)
check("6 P+(-P) = infini", addingPoint(G, point(G.x, curve.p - G.y), curve.p).is_infinity(), True)
check("7 clé hors courbe", verif(point(G.x, G.y + 1), h, sig), False)
check("8 clé = infini", verif(INFINITY, h, sig), False)
check("9 r = 0", verif(Q, h, (0, s)), False)
check("10 r = n", verif(Q, h, (curve.n, s)), False)
check("11 s = 0", verif(Q, h, (r, 0)), False)
check("12 s = n", verif(Q, h, (r, curve.n)), False)
check("13 mauvaise clé publique", verif(key_generation()[1], h, sig), False)
