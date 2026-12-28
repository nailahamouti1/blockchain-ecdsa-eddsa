import importlib.util
import os
import secrets
import sys


DOSSIER = os.path.dirname(os.path.abspath(__file__))


def charger_ecdsa():
    chemin = os.path.join(DOSSIER, "ecdsa_scratch.py")
    spec = importlib.util.spec_from_file_location("ecdsa_projet", chemin)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def signer_avec_meme_k(ecdsa, d, messages):
    original = secrets.randbelow
    k = original(ecdsa.curve.n - 1) + 1
    compteur = {"n": 0}

    def faux_randbelow(n):
        if n == ecdsa.curve.n - 1 and compteur["n"] < 10:
            compteur["n"] += 1
            return k - 1
        return original(n)

    signatures = []
    secrets.randbelow = faux_randbelow
    try:
        for msg in messages:
            z = ecdsa.hash_message(msg)
            r, s = ecdsa.signature_generation(d, z)
            signatures.append({"z": z, "r": r, "s": s, "msg": msg})
    finally:
        secrets.randbelow = original

    return signatures, k


def trouver_collisions(signatures):
    vus = {}
    paires = []
    for i, sig in enumerate(signatures):
        r = sig["r"]
        if r in vus:
            paires.append((vus[r], i))
        else:
            vus[r] = i
    return paires


def recuperer_k_et_d(z1, s1, z2, s2, r, n):
    """
    z1, s1 : hash et s de la premiere signature
    z2, s2 : hash et s de la deuxieme signature
    r: le r commun
    n: ordre de la courbe
    """
    num = (z1 - z2) % n
    den = (s1 - s2) % n
    if den == 0:
        return None, None

    k = (num * pow(den, -1, n)) % n
    d = (((s1 * k - z1) % n) * pow(r, -1, n)) % n
    return k, d


def main():
    ecdsa = charger_ecdsa()
    n = ecdsa.curve.n

    # cle
    d, Q = ecdsa.key_generation()
    print("cle privee :", hex(d)[:26] + "...")
    print()

    # messages differents
    messages = [
        b"virement_100_A_" + secrets.token_hex(6).encode(),
        b"virement_200_B_" + secrets.token_hex(6).encode(),
        b"virement_300_C_" + secrets.token_hex(6).encode(),
    ]

    # avec le meme k
    signatures, k_utilise = signer_avec_meme_k(ecdsa, d, messages)

    print("k utilise :", hex(k_utilise)[:26] + "...")
    print()

    for i, sig in enumerate(signatures):
        print(f"sig[{i}] :")
        print("  msg :", sig["msg"])
        print("  r   :", hex(sig["r"])[:26] + "...")
        print("  s   :", hex(sig["s"])[:26] + "...")
    print()

    #toutes les signatures sont valides
    for sig in signatures:
        ok = ecdsa.signature_verification(Q, sig["z"], (sig["r"], sig["s"]))
        if not ok:
            print("erreur : une signature n'est pas valide")
            return 1
    print("toutes les signatures sont valides")
    print()

    # collisions
    paires = trouver_collisions(signatures)
    print("paires avec le meme r :", paires)
    if not paires:
        print("pas de collision, arret")
        return 0
    print()

    # premiere paire
    i, j = paires[0]
    sig1, sig2 = signatures[i], signatures[j]
    k_rec, d_rec = recuperer_k_et_d(
        sig1["z"], sig1["s"], sig2["z"], sig2["s"], sig1["r"], n
    )

    if k_rec is None:
        print("impossible de recuperer k (s1 == s2)")
        return 0

    print("k recupere  :", hex(k_rec)[:26] + "...")
    print("k original  :", hex(k_utilise)[:26] + "...")
    print("k identique :", k_rec == k_utilise)
    print()

    print("d recupere  :", hex(d_rec)[:26] + "...")
    print("d original  :", hex(d)[:26] + "...")
    print("d identique :", d_rec == d)
    print()

    if k_rec != k_utilise or d_rec != d:
        print("echec de la recuperation")
        return 1

    msg_forge = b"virement_999999_X_" + secrets.token_hex(6).encode()
    z_forge = ecdsa.hash_message(msg_forge)
    r_forge, s_forge = ecdsa.signature_generation(d_rec, z_forge)
    ok_forge = ecdsa.signature_verification(Q, z_forge, (r_forge, s_forge))

    print("message forge :", msg_forge)
    print("signature forgee valide :", ok_forge)
    print()

    if ok_forge:
        print("attaque reussie : cle privee recuperee et signature forgee")
    else:
        print("signature forgee rejetee")

    return 0


if __name__ == "__main__":
    sys.exit(main())