#!/usr/bin/env node
/* Même détecteur, en ligne de commande :  node analyser.mjs capture.pcap  (code de sortie 2 si une attaque est trouvée) */
import { openAsBlob, readFileSync } from 'node:fs';
import { paquets } from './docs/js/lecture.js';
import { Detecteur } from './docs/js/detecteur.js';

const fichier = process.argv[2];
if (!fichier) { console.error('Usage : node analyser.mjs capture.pcap'); process.exit(1); }
try {
  const d = new Detecteur(JSON.parse(readFileSync(new URL('./docs/model/foret.json', import.meta.url))));
  for await (const p of paquets(await openAsBlob(fichier))) d.ajouter(p);
  const { traces, frise, ...b } = d.bilan();
  console.log(JSON.stringify(b, null, 2));
  process.exitCode = b.alertes.length ? 2 : 0;
} catch (e) { console.error(e.message); process.exitCode = 1; }
