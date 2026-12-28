import eddsa_scratch as eddsa


def test_vecteur(nom, seed, expected_pub, message_hex, expected_sig):
    """Teste un vecteur RFC 8032 complet.
    message_hex : chaine hexa (vide pour message vide)."""
    # 1. Deriv de la cle publique
    priv, pub = eddsa.eddsa_cles_depuis_graine(seed)
    assert pub == expected_pub, f"{nom} : cle publique incorrecte"

    # 2. Msg en bytes
    if message_hex:
        message = bytes.fromhex(message_hex)
    else:
        message = b""

    # 3. Signature
    sig = eddsa.eddsa_signer(message, priv)
    assert sig == expected_sig, f"{nom} : signature incorrecte"

    # 4. Verif
    ok = eddsa.eddsa_verifier(message, sig, pub)
    assert ok is True, f"{nom} : vérification échouée"

    # 5. Test negatif
    if message:
        message_modifie = bytes([message[0] ^ 0xFF]) + message[1:]
        ok_neg = eddsa.eddsa_verifier(message_modifie, sig, pub)
        assert ok_neg is False, f"{nom} : un message modifie ne doit pas passer"

    print(f"{nom} : OK")



# TEST 1 : message vide

test_vecteur(
    "TEST 1",
    seed="9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    expected_pub="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    message_hex="",
    expected_sig=(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    ),
)


# TEST 2 : message de 1 octet (0x72)

test_vecteur(
    "TEST 2",
    seed="4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
    expected_pub="3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    message_hex="72",
    expected_sig=(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    ),
)

# TEST 3 : message de 2 octets (0xaf82)
test_vecteur(
    "TEST 3",
    seed="c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
    expected_pub="fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
    message_hex="af82",
    expected_sig=(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    ),
)

print("\nTous les vecteurs RFC 8032 testes avec succes.")