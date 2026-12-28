
import csv
import itertools
import sys
import time

from blockchain import SCHEMES, Blockchain, Bloc, Transaction
from ecdsa_scratch import ecdsa_generer_cles
from eddsa_scratch import eddsa_generer_cles


GENERER_CLES = {"ECDSA": ecdsa_generer_cles, "EdDSA": eddsa_generer_cles}


def mesurer_schema(nom, essais=100):
    """Temps moyens (ms) et tailles (octets) d'un schéma."""
    signer, verifier = SCHEMES[nom]["signer"], SCHEMES[nom]["verifier"]
    t_cles = t_sign = t_verif = 0.0
    for i in range(essais):
        message = f"message {i}"
        t0 = time.perf_counter()
        privee, publique = GENERER_CLES[nom]()
        t1 = time.perf_counter()
        signature = signer(message, privee)
        t2 = time.perf_counter()
        assert verifier(message, signature, publique)
        t3 = time.perf_counter()
        t_cles += t1 - t0
        t_sign += t2 - t1
        t_verif += t3 - t2
    ms = 1000 / essais
    return [nom, t_cles * ms, t_sign * ms, t_verif * ms,
            len(privee) // 2, len(publique) // 2, len(signature) // 2]


def preparer_bloc(n, mode):
    """Crée une blockchain avec UN bloc de n transactions signées (n expéditeurs)."""
    soldes, txs, temps_signature = {}, [], 0.0
    for i in range(n):
        scheme = mode if mode != "mixte" else ("ECDSA" if i % 2 == 0 else "EdDSA")
        cle_privee, cle_publique = GENERER_CLES[scheme]()
        soldes[cle_publique] = 100
        tx = Transaction(cle_publique, "destinataire", 1, nonce=1, scheme=scheme)
        debut = time.perf_counter()
        tx.signer(cle_privee)
        temps_signature += time.perf_counter() - debut
        txs.append(tx)

    bc = Blockchain(soldes, difficulte=2)
    precedent = bc.chaine[-1]
    bloc = Bloc(1, txs, precedent.hash, bc.difficulte)
    bloc.miner()
    bc.chaine.append(bloc)      
    return bc, temps_signature / n


def mesurer_validation(bc, repetitions=3):
    """Meilleur temps (en secondes) de valider_chaine() sur plusieurs essais."""
    meilleur = float("inf")
    for _ in range(repetitions):
        debut = time.perf_counter()
        ok, raison = bc.valider_chaine()
        duree = time.perf_counter() - debut
        assert ok, f"la chaîne du benchmark est invalide : {raison}"
        meilleur = min(meilleur, duree)
    return meilleur


def main():
    tailles = [int(a) for a in sys.argv[1:]] or [10, 100, 1000]
    lignes = []

    entete = ["schema", "cles_ms", "signature_ms", "verification_ms",
              "cle_privee_octets", "cle_publique_octets", "signature_octets"]
    schemas = [mesurer_schema(nom) for nom in ("ECDSA", "EdDSA")]
    print(*entete, sep=" | ")
    for ligne in schemas:
        print(*(f"{v:.3f}" if isinstance(v, float) else v for v in ligne), sep=" | ")
    print()
    with open("resultats_schemas.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(entete)
        w.writerows(schemas)

    print(f"{'schéma':<8}{'tx/bloc':>8}{'signature (ms/tx)':>20}"
          f"{'validation (ms)':>18}{'débit (tx/s)':>15}")
    for mode in ("ECDSA", "EdDSA", "mixte"):
        for n in tailles:
            bc, t_sign = preparer_bloc(n, mode)
            t_valid = mesurer_validation(bc)
            debit = n / t_valid
            print(f"{mode:<8}{n:>8}{t_sign * 1000:>20.4f}"
                  f"{t_valid * 1000:>18.2f}{debit:>15.0f}")
            lignes.append([mode, n, t_sign * 1000, t_valid * 1000, debit])

    with open("resultats_benchmark.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["schema", "transactions_par_bloc", "signature_ms_par_tx",
                    "validation_bloc_ms", "debit_tx_par_s"])
        w.writerows(lignes)
    print("\nRésultats écrits dans resultats_benchmark.csv")


if __name__ == "__main__":
    main()