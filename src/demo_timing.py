import importlib.util
import os
import secrets
import statistics
import sys
import time

DOSSIER = os.path.dirname(os.path.abspath(__file__))
if DOSSIER not in sys.path:
    sys.path.insert(0, DOSSIER)


def charger_ecdsa():
    chemin = os.path.join(DOSSIER, "ecdsa_scratch.py")
    spec = importlib.util.spec_from_file_location("ecdsa_projet", chemin)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def poids_hamming(x):
    return bin(x).count("1")


def mesurer_temps_median(ecdsa, k, iterations=20):
    ecdsa.scalarMultiply(k, ecdsa.G, ecdsa.curve.p)
    durees = []
    for _ in range(iterations):
        debut = time.perf_counter()
        ecdsa.scalarMultiply(k, ecdsa.G, ecdsa.curve.p)
        fin = time.perf_counter()
        durees.append(fin - debut)
    return statistics.median(durees)


def correlation_pearson(xs, ys):
    n = len(xs)
    moy_x = sum(xs) / n
    moy_y = sum(ys) / n
    num = sum((x - moy_x) * (y - moy_y) for x, y in zip(xs, ys))
    den_x = sum((x - moy_x) ** 2 for x in xs)
    den_y = sum((y - moy_y) ** 2 for y in ys)
    if den_x == 0 or den_y == 0:
        return 0.0
    return num / (den_x * den_y) ** 0.5


def main():
    ecdsa = charger_ecdsa()
    n_echantillons = 120
    n_iter = 20

    ks = [secrets.randbelow(ecdsa.curve.n - 1) + 1 for _ in range(n_echantillons)]
    poids = [poids_hamming(k) for k in ks]
    temps = [mesurer_temps_median(ecdsa, k, n_iter) for k in ks]

    corr = correlation_pearson(poids, temps)
    moyenne_poids = statistics.mean(poids)
    moyenne_temps = statistics.mean(temps) * 1000

    print(f"echantillons : {n_echantillons}, iterations par mesure : {n_iter}")
    print(f"poids Hamming moyen : {moyenne_poids:.1f} / 256")
    print(f"temps moyen : {moyenne_temps:.3f} ms")
    print(f"correlation : {corr:.4f}")
    print()

    if corr > 0.3:
        print("LEAK TEMPOREL CONFIRME (corr > 0.3)")
    elif corr > 0.1:
        print("LEAK FAIBLE (0.1 < corr < 0.3)")
    else:
        print("pas de leak clair sur k aleatoires (corr <= 0.1)")
        print("passage au controle par cas extremes")

    k_sparse = 1 << 255
    k_dense = (1 << 256) - 1
    k_half = (1 << 255) | ((1 << 128) - 1)

    t_sparse = mesurer_temps_median(ecdsa, k_sparse, n_iter)
    t_half = mesurer_temps_median(ecdsa, k_half, n_iter)
    t_dense = mesurer_temps_median(ecdsa, k_dense, n_iter)

    print()
    print("controle cas extremes :")
    print(f"  k_sparse (1 bit a 1)      : {t_sparse*1000:.3f} ms")
    print(f"  k_half   (~129 bits a 1)  : {t_half*1000:.3f} ms")
    print(f"  k_dense  (256 bits a 1)   : {t_dense*1000:.3f} ms")
    print(f"  ratio dense / sparse      : {t_dense / t_sparse:.2f}x")
    print()

    if t_dense > t_sparse * 1.2:
        print("DEPENDANCE AU POIDS DE HAMMING CONFIRMEE (cas extremes)")
    else:
        print("pas de difference significative sur les cas extremes")
        print("le bruit de la machine domine")

    return 0


if __name__ == "__main__":
    sys.exit(main())