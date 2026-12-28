# Blockchain avec transactions signées ECDSA et EdDSA

Projet ARMO, M1 SSI.

## Organisation
- src/   : la blockchain, ECDSA, EdDSA et les mesures
- tests/ : les tests unitaires

## Exécution
Python 3 uniquement.

    cd src
    python blockchain.py
    python -m unittest discover -s ../tests -v
    python benchmark.py
