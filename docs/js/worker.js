import { paquets } from './lecture.js';
import { Detecteur } from './detecteur.js';

const foret = fetch(new URL('../model/foret.json', import.meta.url)).then(r => r.json());
self.onmessage = async ({ data: { blob, id } }) => {
  try {
    const d = new Detecteur(await foret);
    for await (const p of paquets(blob, part => self.postMessage({ id, part, n: d.n }))) d.ajouter(p);
    if (!d.n) throw new Error('Aucun paquet TCP ou UDP dans ce fichier.');
    self.postMessage({ id, bilan: d.bilan() });
  } catch (e) { self.postMessage({ id, erreur: e.message || 'Lecture impossible.' }); }
};
