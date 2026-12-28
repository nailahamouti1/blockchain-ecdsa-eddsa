import argparse
import importlib.util
import os
import secrets
import sys


DOSSIER = os.path.dirname(os.path.abspath(__file__))


def charger_ecdsa():
    chemin = os.path.join(DOSSIER, "ecdsa_scratch.py")
    spec = importlib.util.spec_from_file_location("ecdsa_projet", chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def malleabiliser(r, s, n):
    return r, (n - s) % n


def tester_malleabilite(ecdsa, public_key, h, signature):
    r, s = signature
    n = ecdsa.curve.n
    r2, s2 = malleabiliser(r, s, n)
    valide = ecdsa.signature_verification(public_key, h, (r2, s2))
    return (r2, s2), valide, (s == s2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--message", default=None,
                        help="message a signer")
    args = parser.parse_args()

    ecdsa = charger_ecdsa()
    d, Q = ecdsa.key_generation()
    if args.message is not None:
        message = args.message.encode()
    else:
        message = b"paiement_" + secrets.token_hex(12).encode()

    h = ecdsa.hash_message(message)
    r, s = ecdsa.signature_generation(d, h)

    print("Attaque malleabilite ecdsa")
    print()
    print("cle privee :", hex(d)[:26] + "...")
    print("message    :", message)
    print("r          :", hex(r)[:26] + "...")
    print("s          :", hex(s)[:26] + "...")
    print()

    if not ecdsa.signature_verification(Q, h, (r, s)):
        print("signature originale invalide")
        return 1

    sig2, valide2, degenere = tester_malleabilite(ecdsa, Q, h, (r, s))

    if degenere:
        print("cas ou on a s = n/2, relance le script")
        return 0

    r2, s2 = sig2
    print("seconde signature")
    print("  r' =", hex(r2)[:26] + "...")
    print("  s' =", hex(s2)[:26] + "...")
    print("  valide ?", valide2)
    print()

    if valide2:
        print("vulnerable : (r, n - s) est acceptee")
        print("j'ai fabrique une deuxieme signature sans connaitre la cle privee")
    else:
        print("non vulnerable : (r, n - s) rejetee")
        print("la contre-mesure low-s est probablement en place")

    return 0


if __name__ == "__main__":
    sys.exit(main())