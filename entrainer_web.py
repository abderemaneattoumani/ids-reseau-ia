"""
Entraîne le détecteur qui tourne dans la page web.

Le premier modèle (ids_model.ipynb) jugeait un paquet à la fois et retenait les adresses du labo :
il ne servait à rien sur un autre réseau. Celui-ci regarde les 60 derniers paquets reçus par une
machine et ne connaît ni adresse, ni numéro de port : seulement des proportions.

- Entraînement : trafic SIMULÉ ci-dessous (normal, balayage de ports, inondation SYN).
- Test : les VRAIS paquets capturés dans le labo (Datasets/dataset_sample.csv), jamais vus.

    python entrainer_web.py
"""
import json, random
from collections import Counter, deque
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix

ICI = Path(__file__).resolve().parent
TAILLE, MINIMUM, PAS = 60, 20, 10
CLASSES = ["normal", "scan", "flood"]
NOMS = ["ports_visés", "ports_client", "clients", "petits", "variété", "réponses", "bavard", "taille"]


# ---------- Mesures (mêmes calculs que docs/js/detecteur.js) ----------
def mesurer(fen):
    n = len(fen)
    lon = np.array([p["len"] for p in fen], float)
    conv = Counter((p["c"], p["cp"], p["sp"]) for p in fen)
    return [
        len({p["sp"] for p in fen}) / n,
        len({(p["c"], p["cp"]) for p in fen}) / n,
        len({p["c"] for p in fen}) / n,
        float((lon <= 66).mean()),
        float(lon.std() / lon.mean()),
        sum(p["rep"] for p in fen) / n,
        max(conv.values()) / n,
        float(np.log2(lon.mean())),
    ]


class Orienteur:
    """Dit, pour chaque échange, quelle machine rend le service (la cible) et laquelle le demande."""
    def __init__(self):
        self.vus = {}

    def __call__(self, src, sp, dst, dp):
        cle = (src, sp, dst, dp) if (src, sp) < (dst, dp) else (dst, dp, src, sp)
        if cle not in self.vus:
            bas_s, bas_d = sp < 1024, dp < 1024
            self.vus[cle] = (src, sp) if bas_s and not bas_d else (dst, dp)
        rep = self.vus[cle] == (src, sp)
        return dict(cible=src, sp=sp, c=dst, cp=dp, rep=1) if rep else dict(cible=dst, sp=dp, c=src, cp=sp, rep=0)


# ---------- Simulateur ----------
R = random.Random(7)
eph = lambda: R.randint(1024, 65535)
ip = lambda: f"10.{R.randint(0,255)}.{R.randint(0,255)}.{R.randint(1,254)}"
S = "10.9.9.9"


def tcp(c, cp, sp, echanges, tq, tr, fin=True):
    """Une vraie conversation TCP : ouverture, échanges avec accusés, fermeture."""
    o = [(c, cp, S, sp, 74), (S, sp, c, cp, 74), (c, cp, S, sp, 66)]
    for _ in range(echanges):
        o.append((c, cp, S, sp, tq()))
        for _ in range(R.choice([1, 1, 2, 4])):
            o.append((S, sp, c, cp, tr()))
        if R.random() < .8:
            o.append((c, cp, S, sp, 66))
    return o + ([(c, cp, S, sp, 66), (S, sp, c, cp, 66)] if fin else [])


def meler(files, vite=False):
    files, out = [deque(f) for f in files if f], []
    while files:
        f = R.choice(files)
        for _ in range(R.randint(1, 6)):
            if f:
                out.append(f.popleft())
        if not f:
            files.remove(f)
    return out


def normal():
    g, u = R.randrange(9), R.uniform
    n = 260
    if g == 0:   # SSH
        a, b = R.randint(90, 150), R.randint(90, 300)
        return tcp(ip(), eph(), 22, 130, lambda: R.choice([102, a, 66]), lambda: R.choice([102, b, 66]))
    if g == 1:   # site web, beaucoup de visiteurs
        return meler([tcp(ip(), eph(), 443, R.randint(2, 14), lambda: R.randint(120, 900), lambda: R.choice([1514, 1514, R.randint(80, 1500)])) for _ in range(R.randint(5, 40))])
    if g == 2:   # une page : un client, plusieurs connexions
        c = ip()
        return meler([tcp(c, eph(), R.choice([80, 443]), R.randint(3, 20), lambda: R.randint(120, 900), lambda: 1514) for _ in range(R.randint(2, 10))])
    if g == 3:   # DNS
        cl = [ip() for _ in range(R.randint(1, 30))]
        o = []
        for _ in range(n // 2):
            c, p = R.choice(cl), eph()
            o += [(c, p, S, 53, R.randint(70, 110)), (S, 53, c, p, R.randint(90, 420))]
        return o
    if g == 4:   # vidéo, téléchargement
        c, p, k = ip(), eph(), R.choice([1, 2, 3])
        return [x for _ in range(n // 2) for x in [(S, 443, c, p, R.choice([1514, 1514, 1294]))] * k + [(c, p, S, 443, 66)]]
    if g == 5:   # téléphonie
        c, p, sp, t = ip(), eph(), R.randint(10000, 20000), R.choice([214, 134, 74])
        return [(c, p, S, sp, t) if R.random() < .5 else (S, sp, c, p, t) for _ in range(n)]
    if g == 6:   # petites requêtes répétées, une connexion à chaque fois
        c = [ip() for _ in range(R.randint(1, 4))]
        sp = R.choice([80, 443, 8080, 3306, 5432])
        return [x for _ in range(40) for x in tcp(R.choice(c), eph(), sp, R.randint(1, 3), lambda: R.randint(90, 400), lambda: R.randint(80, 900))]
    if g == 7:   # serveur de fichiers et base de données ensemble
        return meler([tcp(ip(), eph(), sp, 30, lambda: R.randint(90, 600), lambda: R.randint(90, 1514)) for sp in R.sample([22, 80, 139, 443, 445, 3306, 5432, 8080], R.randint(2, 5))])
    c, p = ip(), eph()   # connexion longue et presque muette
    return [x for _ in range(n // 2) for x in [(c, p, S, 443, R.choice([66, 67, 97])), (S, 443, c, p, R.choice([66, 66, 97]))]]


def scan():
    c, cp = ip(), eph()
    ports = R.sample(range(1, 10000), 400) if R.random() < .7 else list(range(R.randint(1, 500), 4000))[:400]
    seul, muet, t = R.random() < .6, R.random() < .25, R.choice([58, 60, 74])
    o = []
    for sp in ports:
        q = cp if seul else eph()
        o.append((c, q, S, sp, t))
        if muet and R.random() < .9:
            if R.random() < .5: o.append((c, q, S, sp, t))
        elif R.random() < .04:
            o += [(S, sp, c, q, R.choice([58, 74])), (c, q, S, sp, R.choice([54, 60, 66]))]
        else:
            o.append((S, sp, c, q, R.choice([54, 60])))
    return o


def flood():
    sp, t = R.choice([0, 21, 22, 25, 53, 80, 443, 445, 3306, 8080]), R.choice([54, 58, 60, 60, 74, R.randint(60, 200)])
    faux, c, base, rep = R.random() < .5, ip(), eph(), R.choice([0, 0, .3, .9, 1])
    suite, o = R.random() < .5, []
    for i in range(400):
        a, p = (ip() if faux else c), ((base + i) % 64000 + 1024 if suite else eph())
        o.append((a, p, S, sp, t))
        if R.random() < rep:
            o.append((S, sp, a, p, R.choice([54, 58, 60, 74])))
    return o


def exemples(parties):
    X, y = [], []
    for k in range(parties):
        for lab, fab in enumerate((normal, scan, flood)):
            suite = [(p, lab) for p in fab()]
            if lab and R.random() < .5:           # attaque noyée dans du trafic normal
                part, fond = R.uniform(.1, 1), normal()
                suite = sorted([(p, l, R.random()) for p, l in suite] + [(p, 0, R.random()) for p in fond[:int(len(suite) * part)]], key=lambda z: z[2])
                suite = [z[:2] for z in suite]
            elif R.random() < .3:                 # capture à trous
                suite = [z for z in suite if R.random() < .4]
            o, fen = Orienteur(), deque(maxlen=TAILLE)
            for i, ((a, ap, b, bp, l), v) in enumerate(suite):
                d = o(a, ap, b, bp)
                if d["cible"] != S: continue
                d["len"], d["v"] = l, v
                fen.append(d)
                if len(fen) >= MINIMUM and i % 25 == 0:
                    part = sum(1 for p in fen if p["v"]) / len(fen)
                    if 0 < part < .3: continue    # trop mélangé pour trancher
                    X.append(mesurer(fen)); y.append(lab if part else 0)
    return np.array(X), np.array(y)


def labo():
    """Vrais paquets : fenêtres glissantes, séparées par type de capture."""
    d = pd.read_csv(ICI / "Datasets" / "dataset_sample.csv").sort_values("timestamp")
    X, y = [], []
    for nom, lab in (("normal", 0), ("nmap", 1), ("dos", 2)):
        o, fens, k = Orienteur(), {}, Counter()
        for r in d[d.label == nom].itertuples():
            p = o(r.ip_src, r.port_src, r.ip_dst, r.port_dst); p["len"] = r.packet_length
            h = p["cible"]; fens.setdefault(h, deque(maxlen=TAILLE)).append(p); k[h] += 1
            if len(fens[h]) >= MINIMUM and k[h] % PAS == 0:
                X.append(mesurer(fens[h])); y.append(lab)
    return np.array(X), np.array(y)


if __name__ == "__main__":
    X, y = exemples(700)
    m = RandomForestClassifier(40, max_depth=8, min_samples_leaf=4, class_weight="balanced", random_state=42, n_jobs=3).fit(X, y)
    R.seed(2026)
    Xs, ys = exemples(150)
    Xr, yr = labo()
    cs, cr = confusion_matrix(ys, m.predict(Xs)), confusion_matrix(yr, m.predict(Xr), labels=[0, 1, 2])
    print("simulé, autre tirage\n", cs, round(cs.trace() / cs.sum(), 4)); print("vrais paquets du labo\n", cr)
    print({n: round(float(v), 3) for n, v in zip(NOMS, m.feature_importances_)})
    arbres = []
    for e in m.estimators_:
        t = e.tree_
        arbres.append([[int(t.feature[i]), round(float(t.threshold[i]), 5), int(t.children_left[i]), int(t.children_right[i])] if t.children_left[i] != -1
                       else [round(float(v), 3) for v in t.value[i][0] / t.value[i][0].sum()] for i in range(t.node_count)])
    (ICI / "docs/model/foret.json").write_text(json.dumps({"classes": CLASSES, "taille": TAILLE, "minimum": MINIMUM, "pas": PAS, "mesures": NOMS, "arbres": arbres,
        "essais": {"entrainement": len(y), "simule": cs.tolist(), "labo": cr.tolist()}}, separators=(",", ":"), ensure_ascii=False), encoding="utf8")
    (ICI / "tests/reference.json").write_text(json.dumps({"x": Xr.round(6).tolist(), "p": m.predict_proba(Xr).round(3).tolist()}))
