# Blockchain avec transactions signées ECDSA et EdDSA

Projet ARMO, M1 SSI.

## Organisation
- src/   : la blockchain, ECDSA, EdDSA, les mesures, les attaques et leurs tests
- tests/ : les tests de la blockchain, ECDSA et EdDSA

## Exécution
Python 3. Les tests utilisent pytest : python -m pip install pytest

    cd src
    python blockchain.py
    python -m pytest . ../tests -v -s
    python benchmark.py

## Attaques (depuis src)

    python attaque_malleabilite.py
    python attaque_nonce_reuse.py
    python demo_timing.py
