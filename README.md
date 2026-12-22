# Détecteur d'intrusion réseau

Déposez une capture réseau (`.pcap`, `.pcapng`) : une IA y cherche les balayages de ports et les inondations, et dit qui attaque, qui est visé et quoi faire. Le fichier est lu dans le navigateur et n'est jamais envoyé.

Page : https://abderemaneattoumani.github.io/ids-reseau-ia/

## Comment il décide

Pour chaque machine, il regarde les 60 derniers paquets et calcule 8 proportions : ports différents, clients différents, part de petits paquets, variété des tailles, part de réponses, etc. Une forêt de 40 arbres de décision classe ce groupe : normal, balayage ou inondation. Il faut deux jugements de suite pour lever une alerte.

Il n'utilise ni les adresses IP, ni les numéros de port, ni le contenu des paquets. C'est ce qui lui permet de marcher sur un autre réseau que le mien.

## Résultats

| Essai | Résultat |
|---|---|
| Vrais paquets de mon labo (VirtualBox, Kali, Ubuntu), jamais vus à l'entraînement | 121 groupes bien classés sur 121 |
| Trafic simulé, autre tirage | 99,97 % |

L'entraînement se fait uniquement sur du trafic simulé (`entrainer_web.py`). L'essai sur le labo est petit : 1 246 paquets, un seul réseau, deux outils d'attaque.

## Limites

Il ne voit pas un balayage très lent, un balayage d'un seul port sur beaucoup de machines, un mot de passe deviné ou un virus. Il complète un pare-feu et un outil comme Suricata, il ne les remplace pas.

## La première version

`ids_model.ipynb` jugeait chaque paquet séparément : 99,90 % de réussite, soit 1 erreur sur 970 paquets de test. Mais elle utilisait les adresses et les ports de mon labo, et ne pouvait donc pas marcher ailleurs. Le notebook est gardé pour montrer le chemin.

## Utilisation

```bash
node analyser.mjs capture.pcap     # même détecteur en ligne de commande (code de sortie 2 si attaque)
npm test                           # tests (Node 20 ou plus)
pip install -r requirements.txt
python entrainer_web.py            # réentraîner et réévaluer
```

Pour capturer du trafic : `sudo tcpdump -i eth0 -w capture.pcap`. N'analysez que des réseaux dont vous avez la charge.

## Fichiers

- `docs/` : la page (`js/lecture.js` lit les captures, `js/detecteur.js` décide, `js/trafic.js` dessine)
- `entrainer_web.py` : simulateur, entraînement et essais
- `pcap_to_csv.py` : conversion d'une capture en CSV étiqueté
- `Datasets/dataset_sample.csv` : extrait du labo
- `tests/` : tests automatiques

Licence CC BY-NC 4.0. Abdérémane Attoumani.
