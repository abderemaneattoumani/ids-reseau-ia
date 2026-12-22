import { trafic } from './trafic.js';

const $ = s => document.querySelector(s);
const el = (nom, texte, classe) => { const e = document.createElement(nom); if (texte) e.textContent = texte; if (classe) e.className = classe; return e; };
const nb = n => n.toLocaleString('fr-FR').replaceAll('\u202f', '\u00a0'), pl = (n, s, p = s + 's') => `${nb(n)} ${n > 1 ? p : s}`;

const etroit = () => matchMedia('(max-width:52rem) and (orientation:portrait)').matches;
const cadre = (l, h) => {
  if (!etroit()) return { x: l * 0.73, y: h * 0.5, r: Math.min(l * 0.155, h * 0.275) };
  const haut = $('main').offsetTop + $('main').offsetHeight, bas = h - 56, r = Math.min(l * 0.27, (bas - haut) / 3.3);
  return { x: l / 2, y: (haut + bas) / 2 + 6, r: Math.max(r, 64) };
};
const dessin = trafic($('#trafic'), cadre);

const regle = window.trustedTypes?.createPolicy('detecteur', { createScriptURL: u => { if (new URL(u).origin === location.origin) return u; throw new TypeError('adresse refusée'); } });
const adresse = new URL('./worker.js', import.meta.url).href;
const ouvrier = new Worker(regle ? regle.createScriptURL(adresse) : adresse, { type: 'module' });

let tour = 0, bilan = null, nom = '';
const etat = (t, ko) => { $('#etat').textContent = t; $('#etat').classList.toggle('ko', !!ko); };
function analyser(blob, n) {
  nom = n; bilan = null; dessin.vider(); $('#resultat').hidden = true; $('#avance').hidden = false; $('#avance').value = 0;
  etat('Lecture de la capture.');
  ouvrier.postMessage({ blob, id: ++tour });
}
ouvrier.onerror = () => { $('#avance').hidden = true; etat('Le détecteur n’a pas pu démarrer. Rechargez la page.', true); };
ouvrier.onmessage = async ({ data: d }) => {
  if (d.id !== tour) return;
  if (d.part !== undefined) { $('#avance').value = d.part; etat(`${nb(d.n)} paquets lus.`); return; }
  $('#avance').hidden = true;
  if (d.erreur) { etat(d.erreur, true); return; }
  bilan = d.bilan; const moi = tour;
  montrer(bilan);
  await dessin.jouer(bilan.traces, Math.min(9000, 2500 + bilan.traces.length * 5), bilan.paquets, part => { etat(`${nb(Math.round(part * bilan.paquets))} paquets analysés.`); });
  if (moi !== tour) return;
  const b = el('a', 'Voir le détail'); b.href = '#resultat';
  $('#etat').replaceChildren(resume(bilan) + ' ', b);
};

const titre = a => a.type === 'scan' ? 'Balayage de ports' : a.syn ? 'Inondation SYN' : 'Inondation';
const resume = b => b.alertes.length ? `${pl(b.alertes.length, 'attaque trouvée', 'attaques trouvées')} dans ${pl(b.paquets, 'paquet')}.` : `Aucune attaque trouvée dans ${pl(b.paquets, 'paquet')}.`;
function temps(s) {
  if (s < 1) return `${Math.max(1, Math.round(s * 1000))} ms`;
  if (s < 60) return `${s.toLocaleString('fr-FR', { maximumFractionDigits: 1 })} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
  return `${Math.floor(s / 3600)} h ${Math.round(s % 3600 / 60)} min`;
}
const CONSEIL = {
  scan: a => `Bloquez ${a.sources[0].ip} sur le pare-feu, puis fermez les ports ouverts qui ne servent pas. Si cette machine est à vous, cherchez pourquoi elle explore le réseau.`,
  flood: a => a.nbSources > 20 ? `Les adresses changent sans arrêt : elles sont sans doute fausses, les bloquer une à une ne sert à rien. ${a.syn ? 'Activez les SYN cookies et limitez' : 'Limitez'} les nouvelles connexions par seconde.`
    : `Bloquez ${a.sources[0].ip} sur le pare-feu${a.syn ? ', activez les SYN cookies' : ''} et limitez les nouvelles connexions par seconde.`,
};
function montrer(b) {
  $('#titre').textContent = resume(b);
  $('#resume').textContent = `${nom}, ${temps(b.duree)} de trafic, ${pl(b.nbMachines, 'machine sollicitée', 'machines sollicitées')}.` + (b.ignores ? ` ${pl(b.ignores, 'paquet ignoré', 'paquets ignorés')} (ni TCP ni UDP).` : '') + (b.alertes.length ? '' : ' Cela ne prouve pas que tout va bien : regardez plus bas ce que le détecteur ne voit pas.');
  $('#alertes').replaceChildren(...b.alertes.slice(0, 50).map(a => {
    const li = el('li', '', a.type === 'scan' ? 's' : 'f'), g = el('div'), f = el('div', '', 'faits'), d = el('div');
    f.append(el('p', a.nbSources > 1 ? `De ${nb(a.nbSources)} adresses, surtout ${a.sources[0].ip}` : `De ${a.sources[0].ip}`), el('p', `Vers ${a.cible}`));
    g.append(el('h3', titre(a)), f);
    d.append(el('p', `${pl(a.paquets, 'paquet')} en ${temps(a.fin - a.debut)}, ${a.port !== null ? `tous sur le port ${a.port}` : `sur ${nb(a.ports)} ports différents`}. Commence à ${temps(a.debut)}. L’IA en est sûre à ${Math.round(a.sure * 100)} %.`), el('p', CONSEIL[a.type](a), 'conseil'));
    d.className = 'faits'; li.append(g, d); return li;
  }));
  const max = Math.max(...b.frise.barres, 1), w = b.frise.pas;
  $('#frise').replaceChildren(...b.frise.barres.map((v, i) => {
    const a = b.alertes.find(a => a.debut < (i + 1) * w && a.fin >= i * w), e = el('i', '', a ? (a.type === 'scan' ? 's' : 'f') : 'n');
    e.style.setProperty('--h', v ? `max(3px, ${v / max * 100}%)` : '0');
    e.onpointerenter = () => { $('#lecture').textContent = `À ${temps(i * w)} : ${pl(v, 'paquet')}${a ? ', ' + titre(a).toLowerCase().replace('syn', 'SYN') : ''}.`; };
    return e;
  }));
  $('#fin').textContent = temps(b.duree); $('#lecture').textContent = 'Survolez ou touchez une barre pour la lire.';
  $('#machines').replaceChildren(...b.machines.map(m => { const d = el('div'); d.append(el('dt', m.ip), el('dd', pl(m.n, 'paquet'))); return d; }));
  $('#resultat').hidden = false;
}

$('#ouvrir').onchange = e => { const f = e.target.files[0]; if (f) analyser(f, f.name); e.target.value = ''; };
$('#labo').onclick = async () => {
  try { const r = await fetch(new URL('../model/labo.csv', import.meta.url)); if (!r.ok) throw 0; analyser(await r.blob(), 'Un extrait de 1 246 paquets de mon labo'); }
  catch { etat('L’extrait du labo n’a pas pu être chargé. Vérifiez votre connexion.', true); }
};
let survol = 0;
addEventListener('dragenter', e => { if (e.dataTransfer?.types.includes('Files')) { survol++; $('#depot').hidden = false; } });
addEventListener('dragleave', () => { if (--survol <= 0) { survol = 0; $('#depot').hidden = true; } });
addEventListener('dragover', e => e.preventDefault());
addEventListener('drop', e => { e.preventDefault(); survol = 0; $('#depot').hidden = true; const f = e.dataTransfer.files[0]; if (f) { scrollTo(0, 0); analyser(f, f.name); } });

$('#rapport').onclick = () => {
  if (!bilan) return;
  const { traces, frise, ...r } = bilan;
  const a = el('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify({ capture: nom, analyse: new Date().toISOString(), ...r }, null, 2)], { type: 'application/json' }));
  a.download = 'rapport-detecteur.json'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
fetch(new URL('../model/foret.json', import.meta.url)).then(r => r.json()).then(({ essais: e }) => {
  const total = e.labo.flat().reduce((a, b) => a + b), bon = e.labo.reduce((s, l, i) => s + l[i], 0);
  $('#x-entr').textContent = nb(e.entrainement); $('#x-labo').textContent = `${bon} groupes bien classés sur ${total}`;
}).catch(() => {});
