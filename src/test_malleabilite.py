import importlib.util
import os
import pytest


DOSSIER = os.path.dirname(os.path.abspath(__file__))


def charger_ecdsa():
    chemin = os.path.join(DOSSIER, "ecdsa_scratch.py")
    spec = importlib.util.spec_from_file_location("ecdsa_projet", chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

ecdsa = charger_ecdsa()
def test_malleabilite_presente():
    d, Q = ecdsa.key_generation()
    message = b"test_malleabilite"
    h = ecdsa.hash_message(message)
    r, s = ecdsa.signature_generation(d, h)

    n = ecdsa.curve.n
    s2 = (n - s) % n

    if s == s2:
        pytest.skip("cas rare s = n/2, non representatif")

    # Avec le code actuel, (r, s2) est acceptee -> test passe
    # Avec low-s en place, (r, s2) sera rejetee -> test echoue
    assert ecdsa.signature_verification(Q, h, (r, s2)) is True


def test_signature_originale_valide():
    d, Q = ecdsa.key_generation()
    h = ecdsa.hash_message(b"test_signature_valide")
    r, s = ecdsa.signature_generation(d, h)
    assert ecdsa.signature_verification(Q, h, (r, s)) is True