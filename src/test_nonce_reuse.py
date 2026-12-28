import importlib.util
import os
import secrets
import pytest


DOSSIER = os.path.dirname(os.path.abspath(__file__))


def charger_ecdsa():
    chemin = os.path.join(DOSSIER, "ecdsa_scratch.py")
    spec = importlib.util.spec_from_file_location("ecdsa_projet", chemin)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ecdsa = charger_ecdsa()


def test_signatures_avec_meme_k_ont_meme_r():
    d, Q = ecdsa.key_generation()
    n = ecdsa.curve.n

    original = secrets.randbelow
    k = original(n - 1) + 1

    def faux(n_arg):
        if n_arg == n - 1:
            return k - 1
        return original(n_arg)

    secrets.randbelow = faux
    try:
        z1 = ecdsa.hash_message(b"message_1")
        z2 = ecdsa.hash_message(b"message_2")
        r1, s1 = ecdsa.signature_generation(d, z1)
        r2, s2 = ecdsa.signature_generation(d, z2)
    finally:
        secrets.randbelow = original

    assert r1 == r2


def test_recuperation_d_possible():
    d, Q = ecdsa.key_generation()
    n = ecdsa.curve.n

    original = secrets.randbelow
    k = original(n - 1) + 1

    def faux(n_arg):
        if n_arg == n - 1:
            return k - 1
        return original(n_arg)

    secrets.randbelow = faux
    try:
        z1 = ecdsa.hash_message(b"msg_A")
        z2 = ecdsa.hash_message(b"msg_B")
        r1, s1 = ecdsa.signature_generation(d, z1)
        r2, s2 = ecdsa.signature_generation(d, z2)
    finally:
        secrets.randbelow = original

    if r1 != r2:
        pytest.skip("r differents alr pas de reutilisation")
    if s1 == s2:
        pytest.skip("s identiques, cas degenere")

    k_rec = ((z1 - z2) * pow((s1 - s2) % n, -1, n)) % n
    d_rec = (((s1 * k_rec - z1) % n) * pow(r1, -1, n)) % n

    assert d_rec == d