
import unittest

import blockchain
from blockchain import Blockchain, Transaction, racine_merkle, sha256

_vrais_schemas = dict(blockchain.SCHEMES)


def setUpModule():
    """Ces tests portent sur la blockchain seule : signatures factices."""
    faux = {"signer": blockchain.fausse_signer,
            "verifier": blockchain.fausse_verifier}
    blockchain.SCHEMES.update({"ECDSA": faux, "EdDSA": faux})


def tearDownModule():
    blockchain.SCHEMES.update(_vrais_schemas)


def tx_signee(exp, dest, montant, nonce, scheme="ECDSA"):
    t = Transaction(exp, dest, montant, nonce, scheme)
    t.signer(exp)  
    return t


class TestBlockchain(unittest.TestCase):
    def setUp(self):
        self.bc = Blockchain({"naila": 100, "tasnim": 50}, difficulte=2)

    def test_hash_connu(self):
        self.assertEqual(
            sha256("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_transaction_valide_acceptee(self):
        ok, _ = self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1))
        self.assertTrue(ok)

    def test_signature_falsifiee_refusee(self):
        t = tx_signee("Ali", "Sara", 5, 1)
        t.montant = 50  # modifié après signature
        ok, raison = self.bc.ajouter_transaction(t)
        self.assertFalse(ok)
        self.assertIn("signature", raison)

    def test_schema_inconnu_refuse(self):
        t = tx_signee("Ali", "Sara", 5, 1)
        t.scheme = "RSA"
        self.assertFalse(self.bc.ajouter_transaction(t)[0])

    def test_rejeu_refuse(self):
        t = tx_signee("Ali", "Sara", 5, 1)
        self.assertTrue(self.bc.ajouter_transaction(t)[0])
        self.bc.miner_bloc()
        ok, raison = self.bc.ajouter_transaction(t)  # même transaction renvoyée
        self.assertFalse(ok)
        self.assertIn("nonce", raison)

    def test_solde_insuffisant_refuse(self):
        ok, raison = self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 1000, 1))
        self.assertFalse(ok)
        self.assertIn("solde", raison)

    def test_montant_non_entier_refuse(self):
        for montant in (float("nan"), float("inf"), 2.5, "5", True, 0, -3):
            ok, raison = self.bc.ajouter_transaction(
                tx_signee("Ali", "Sara", montant, 1))
            self.assertFalse(ok, montant)
            self.assertIn("montant", raison)

    def test_signature_fausse_dans_un_bloc_detectee(self):
        t = tx_signee("Ali", "Sara", 5, 1)
        self.bc.ajouter_transaction(t)
        t.signature = "sig:faux"  # altérée après l'ajout, avant le minage
        self.bc.miner_bloc()
        ok, raison = self.bc.valider_chaine()
        self.assertFalse(ok)
        self.assertIn("signature", raison)

    def test_deux_schemas_dans_meme_bloc(self):
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1, "ECDSA"))
        self.bc.ajouter_transaction(tx_signee("Sara", "Ali", 3, 1, "EdDSA"))
        self.bc.miner_bloc()
        self.assertEqual(self.bc.valider_chaine(), (True, "ok"))
        self.assertEqual(self.bc.solde("Ali"), 98)
        self.assertEqual(self.bc.solde("Sara"), 52)

    def test_chaine_valide(self):
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1))
        self.bc.miner_bloc()
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 7, 2))
        self.bc.miner_bloc()
        self.assertEqual(self.bc.valider_chaine(), (True, "ok"))

    def test_modification_detectee(self):
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1))
        self.bc.miner_bloc()
        self.bc.chaine[1].transactions[0].montant = 500
        self.assertFalse(self.bc.valider_chaine()[0])

    def test_chainage_rompu_detecte(self):
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1))
        self.bc.miner_bloc()
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 7, 2))
        self.bc.miner_bloc()
        self.bc.chaine[1].hash_precedent = "0" * 64
        self.assertFalse(self.bc.valider_chaine()[0])

    def test_pow_invalide_detectee(self):
        self.bc.ajouter_transaction(tx_signee("Ali", "Sara", 5, 1))
        self.bc.miner_bloc()
        self.bc.chaine[1].hash = "f" * 64
        self.assertFalse(self.bc.valider_chaine()[0])

    def test_merkle_change_si_transaction_change(self):
        a, b = sha256("a"), sha256("b")
        self.assertNotEqual(racine_merkle([a, b]), racine_merkle([a, sha256("c")]))
        self.assertEqual(racine_merkle([a, b]), racine_merkle([a, b]))


if __name__ == "__main__":
    unittest.main() 