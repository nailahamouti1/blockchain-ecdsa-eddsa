
import hashlib
import json
import time

from ecdsa_scratch import ecdsa_generer_cles, ecdsa_signer, ecdsa_verifier
from eddsa_scratch import eddsa_generer_cles, eddsa_signer, eddsa_verifier


def sha256(texte: str) -> str:
    """Empreinte SHA-256 d'un texte (en hexadécimal)."""
    return hashlib.sha256(texte.encode()).hexdigest()

def fausse_signer(message, cle_privee):
    return "sig:" + cle_privee + ":" + sha256(message)


def fausse_verifier(message, signature, cle_publique):
    return signature == "sig:" + cle_publique + ":" + sha256(message)


SCHEMES = {
    "ECDSA": {"signer": ecdsa_signer, "verifier": ecdsa_verifier},
    "EdDSA": {"signer": eddsa_signer, "verifier": eddsa_verifier},
}


# transaction
class Transaction:
    def __init__(self, expediteur, destinataire, montant, nonce,
                 scheme="ECDSA", signature=""):
        self.expediteur = expediteur      
        self.destinataire = destinataire  
        self.montant = montant
        self.nonce = nonce                
        self.scheme = scheme              
        self.signature = signature

    def message(self) -> str:
        """Ce qui est signé (tout sauf la signature)."""
        return (f"{self.scheme}|{self.expediteur}|{self.destinataire}|"
                f"{self.montant}|{self.nonce}")

    def signer(self, cle_privee):
        self.signature = SCHEMES[self.scheme]["signer"](self.message(), cle_privee)

    def signature_valide(self) -> bool:
        if self.scheme not in SCHEMES:
            return False
        return SCHEMES[self.scheme]["verifier"](
            self.message(), self.signature, self.expediteur)

    def tx_id(self) -> str:
        """Identifiant de la transaction (utilisé dans l'arbre de Merkle)."""
        return sha256(self.message() + "|" + str(self.signature))

    def __str__(self):
        return (f"[{self.scheme}] {self.expediteur} -> {self.destinataire} : "
                f"{self.montant} (nonce {self.nonce})")

# arbre de merkle
def racine_merkle(hashes):
    """Un seul hash qui résume une liste de hash."""
    if not hashes:
        return sha256("")
    niveau = list(hashes)
    while len(niveau) > 1:
        if len(niveau) % 2 == 1:          
            niveau.append(niveau[-1])
        niveau = [sha256(niveau[i] + niveau[i + 1])
                  for i in range(0, len(niveau), 2)]
    return niveau[0]



# bloc et proof of work 
class Bloc:
    def __init__(self, index, transactions, hash_precedent, difficulte):
        self.index = index
        self.transactions = transactions
        self.hash_precedent = hash_precedent
        self.difficulte = difficulte
        self.horodatage = time.time()
        self.racine_merkle = racine_merkle([t.tx_id() for t in transactions])
        self.nonce_pow = 0
        self.hash = self.calculer_hash()

    def calculer_hash(self) -> str:
        return sha256(f"{self.index}|{self.hash_precedent}|{self.racine_merkle}|"
                      f"{self.horodatage}|{self.difficulte}|{self.nonce_pow}")

    def miner(self):
        """Preuve de travail : chercher un hash qui commence par N zéros."""
        cible = "0" * self.difficulte
        while not self.hash.startswith(cible):
            self.nonce_pow += 1
            self.hash = self.calculer_hash()

# blockchain
class Blockchain:
    def __init__(self, soldes_initiaux, difficulte=3):
        self.difficulte = difficulte
        self.soldes_initiaux = dict(soldes_initiaux)
        self.en_attente = []
        
        genese = Bloc(0, [], self._hash_genese(), difficulte)
        genese.miner()
        self.chaine = [genese]

    def _hash_genese(self):
        return sha256(json.dumps(self.soldes_initiaux, sort_keys=True))

    # regle de validite dune transaction 
    @staticmethod
    def _appliquer(tx, soldes, nonces, verifier=True):
        """Vérifie la transaction et met à jour soldes/nonces. -> (ok, raison)"""
        if tx.scheme not in SCHEMES:
            return False, "schéma de signature inconnu"
        if verifier and not tx.signature_valide():
            return False, "signature invalide"
        if tx.nonce != nonces.get(tx.expediteur, 0) + 1:
            return False, "nonce incorrect (rejeu ou transaction hors ordre)"
        if type(tx.montant) is not int or tx.montant <= 0:
            return False, "montant invalide"
        if soldes.get(tx.expediteur, 0) < tx.montant:
            return False, "solde insuffisant"
        soldes[tx.expediteur] -= tx.montant
        soldes[tx.destinataire] = soldes.get(tx.destinataire, 0) + tx.montant
        nonces[tx.expediteur] = tx.nonce
        return True, "ok"

    def _etat_courant(self):
        """Soldes et nonces après tous les blocs ET les transactions en attente.
        Les signatures ne sont pas revérifiées ici : elles l'ont été à l'ajout
        (valider_chaine() les vérifie toutes)."""
        soldes, nonces = dict(self.soldes_initiaux), {}
        for bloc in self.chaine:
            for tx in bloc.transactions:
                self._appliquer(tx, soldes, nonces, verifier=False)
        for tx in self.en_attente:
            self._appliquer(tx, soldes, nonces, verifier=False)
        return soldes, nonces

    def ajouter_transaction(self, tx):
        soldes, nonces = self._etat_courant()
        ok, raison = self._appliquer(tx, soldes, nonces)
        if ok:
            self.en_attente.append(tx)
        return ok, raison

    def miner_bloc(self):
        if not self.en_attente:
            return None
        dernier = self.chaine[-1]
        bloc = Bloc(dernier.index + 1, self.en_attente, dernier.hash, self.difficulte)
        bloc.miner()
        self.chaine.append(bloc)
        self.en_attente = []
        return bloc

    def solde(self, adresse):
        return self._etat_courant()[0].get(adresse, 0)

    def valider_chaine(self):
        """Rejoue toute la chaîne. -> (True, 'ok') ou (False, raison)"""
        genese = self.chaine[0]
        if genese.hash_precedent != self._hash_genese():
            return False, "bloc 0 : soldes initiaux modifiés"

        soldes, nonces = dict(self.soldes_initiaux), {}
        for i, bloc in enumerate(self.chaine):
            if bloc.hash != bloc.calculer_hash():
                return False, f"bloc {i} : hash incorrect (contenu modifié)"
            if bloc.difficulte != self.difficulte or \
                    not bloc.hash.startswith("0" * self.difficulte):
                return False, f"bloc {i} : preuve de travail invalide"
            racine = racine_merkle([t.tx_id() for t in bloc.transactions])
            if bloc.racine_merkle != racine:
                return False, f"bloc {i} : racine de Merkle incorrecte"
            if i > 0 and bloc.hash_precedent != self.chaine[i - 1].hash:
                return False, f"bloc {i} : chaînage rompu"
            for tx in bloc.transactions:
                ok, raison = self._appliquer(tx, soldes, nonces)
                if not ok:
                    return False, f"bloc {i} : transaction refusée ({raison})"
        return True, "ok"

if __name__ == "__main__":
    naila_priv, naila = ecdsa_generer_cles()
    tasnim_priv, tasnim = eddsa_generer_cles()
    _, karim = ecdsa_generer_cles()
    bc = Blockchain({naila: 100, tasnim: 50}, difficulte=3)

    t1 = Transaction(naila, tasnim, 5, nonce=1, scheme="ECDSA")
    t1.signer(naila_priv)
    t2 = Transaction(tasnim, karim, 2, nonce=1, scheme="EdDSA")
    t2.signer(tasnim_priv)
    for nom, t in (("Naila -> Tasnim (ECDSA)", t1), ("Tasnim -> Karim (EdDSA)", t2)):
        print("Ajout :", nom, "->", bc.ajouter_transaction(t))

    print("Rejeu de t1 ->", bc.ajouter_transaction(t1))

    print("Minage du bloc 1...")
    bloc = bc.miner_bloc()
    print(f"Bloc {bloc.index} miné, hash = {bloc.hash[:16]}..., "
          f"essais = {bloc.nonce_pow}")
    print("Validation de la chaîne :", bc.valider_chaine())

    print("\nOn triche : Naila ne donne plus 5 mais 500...")
    bc.chaine[1].transactions[0].montant = 500
    print("Validation de la chaîne :", bc.valider_chaine())