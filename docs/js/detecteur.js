/*
 * Le détecteur. Pour chaque machine qui rend un service, il regarde les 60 derniers paquets
 * et les décrit par 8 proportions. Une forêt de 40 arbres de décision tranche :
 * trafic normal, balayage de ports, ou inondation. Mêmes calculs que entrainer_web.py.
 */
export class Orienteur {
  constructor() { this.vus = new Map(); }
  lire(p) {
    const ab = p.src < p.dst || (p.src === p.dst && p.sp < p.dp);
    const cle = ab ? `${p.src} ${p.sp} ${p.dst} ${p.dp}` : `${p.dst} ${p.dp} ${p.src} ${p.sp}`;
    let sens = this.vus.get(cle);
    if (sens === undefined) {
      let srcSert;
      const d = p.drapeaux;
      if (d >= 0 && (d & 0x12) === 0x02) srcSert = false;       // SYN : l'expéditeur demande
      else if (d >= 0 && (d & 0x12) === 0x12) srcSert = true;   // SYN-ACK : il répond
      else srcSert = p.sp < 1024 && p.dp >= 1024;
      sens = srcSert === ab; // vrai si la première extrémité de la clé rend le service
      this.vus.set(cle, sens);
      if (this.vus.size > 200000) for (const k of this.vus.keys()) { this.vus.delete(k); if (this.vus.size <= 150000) break; }
    }
    return sens === ab
      ? { cible: p.src, sp: p.sp, c: p.dst, cp: p.dp, rep: 1, len: p.len, t: p.t, syn: 0 }
      : { cible: p.dst, sp: p.dp, c: p.src, cp: p.sp, rep: 0, len: p.len, t: p.t, syn: p.drapeaux >= 0 && (p.drapeaux & 0x12) === 0x02 ? 1 : 0 };
  }
}

export function mesurer(f) {
  const n = f.length, ports = new Set(), pc = new Set(), cl = new Set(), conv = new Map();
  let petits = 0, somme = 0, carres = 0, rep = 0, max = 0;
  for (const p of f) {
    ports.add(p.sp); pc.add(p.c + ' ' + p.cp); cl.add(p.c);
    const k = `${p.c} ${p.cp} ${p.sp}`, v = (conv.get(k) || 0) + 1;
    conv.set(k, v); if (v > max) max = v;
    if (p.len <= 66) petits++;
    somme += p.len; carres += p.len * p.len; rep += p.rep;
  }
  const moy = somme / n;
  return [ports.size / n, pc.size / n, cl.size / n, petits / n, Math.sqrt(Math.max(0, carres / n - moy * moy)) / moy, rep / n, max / n, Math.log2(moy)];
}

export function juger(foret, x) {
  const s = [0, 0, 0];
  for (const a of foret.arbres) {
    let i = 0;
    while (a[i].length === 4) i = Math.fround(x[a[i][0]]) <= a[i][1] ? a[i][2] : a[i][3];
    for (let k = 0; k < 3; k++) s[k] += a[i][k];
  }
  return s.map(v => v / foret.arbres.length);
}

const BARRES = 120, GARDES = 5000;

export class Detecteur {
  constructor(foret) {
    this.foret = foret; this.o = new Orienteur(); this.cibles = new Map(); this.alertes = [];
    this.n = 0; this.ignores = 0; this.debut = Infinity; this.fin = -Infinity;
    this.barres = []; this.pas = 0.05; this.traces = []; this.un = 1; this.machines = new Map();
  }
  ajouter(brut) {
    if (!brut) { this.ignores++; return; }
    const p = this.o.lire(brut), i = this.n++;
    if (this.debut === Infinity) this.debut = p.t;
    this.fin = Math.max(this.fin, p.t);
    p.t = Math.max(0, p.t - this.debut);
    if (this.machines.size < 50000 || this.machines.has(p.cible)) this.machines.set(p.cible, (this.machines.get(p.cible) || 0) + 1);

    // frise : la largeur d'une barre double quand la capture s'allonge
    while (p.t / this.pas >= BARRES) {
      const b = []; this.barres.forEach((v, k) => { b[k >> 1] = (b[k >> 1] || 0) + (v || 0); }); this.barres = b; this.pas *= 2;
    }
    const b = Math.floor(p.t / this.pas); this.barres[b] = (this.barres[b] || 0) + 1;

    // échantillon régulier pour le dessin
    if (i % this.un === 0) {
      this.traces.push(p);
      if (this.traces.length > GARDES) { this.traces = this.traces.filter((_, k) => k % 2 === 0); this.un *= 2; }
    }

    let c = this.cibles.get(p.cible);
    if (!c) {
      if (this.cibles.size > 20000) this.cibles.delete(this.cibles.keys().next().value);
      this.cibles.set(p.cible, (c = { f: [], n: 0, suite: 0, type: 0, calme: 0, alerte: null }));
    }
    if (c.f.length && p.t - c.f.at(-1).t > 120) { this.clore(c); c.f = []; c.suite = 0; }
    c.f.push(p); if (c.f.length > this.foret.taille) c.f.shift();
    if (c.alerte) this.noter(c.alerte, p);
    if (++c.n % this.foret.pas || c.f.length < this.foret.minimum) return;

    const s = juger(this.foret, mesurer(c.f)), type = s[1] >= 0.6 ? 1 : s[2] >= 0.6 ? 2 : 0;
    if (type) {
      c.suite = type === c.type ? c.suite + 1 : 1; c.type = type; c.calme = 0;
      if (c.alerte && c.alerte.type !== type && c.suite >= 2) this.clore(c);
      if (!c.alerte && c.suite >= 2) { // deux jugements de suite : une seule fenêtre bizarre ne suffit pas
        c.alerte = { type, cible: p.cible, debut: c.f[0].t, fin: p.t, paquets: 0, syn: 0, demandes: 0, sources: new Map(), ports: new Set(), sure: 0, juges: 0 };
        c.f.forEach(q => this.noter(c.alerte, q));
      }
      if (c.alerte) { c.alerte.fin = p.t; c.alerte.sure += s[type]; c.alerte.juges++; c.alerte.vu = c.alerte.paquets; }
    } else { c.suite = 0; c.type = 0; if (++c.calme >= 4) this.clore(c); }
  }
  noter(a, p) {
    a.paquets++; a.syn += p.syn; if (!p.rep) a.demandes++;
    if (a.sources.size < 20000 || a.sources.has(p.c)) a.sources.set(p.c, (a.sources.get(p.c) || 0) + 1);
    a.ports.add(p.sp);
  }
  clore(c) { if (c.alerte) { this.alertes.push(c.alerte); c.alerte = null; c.calme = 0; } }

  bilan() {
    for (const c of this.cibles.values()) this.clore(c);
    const alertes = this.alertes.sort((a, b) => a.debut - b.debut).map(a => {
      const s = [...a.sources].sort((x, y) => y[1] - x[1]);
      return { type: this.foret.classes[a.type], cible: a.cible, debut: a.debut, fin: a.fin, paquets: a.vu, syn: a.syn > a.demandes * 0.8, sources: s.slice(0, 5).map(([ip, n]) => ({ ip, n })), nbSources: s.length,
        ports: a.ports.size, port: a.ports.size === 1 ? [...a.ports][0] : null, sure: a.sure / a.juges };
    });
    const type = p => { const a = alertes.find(a => a.cible === p.cible && p.t >= a.debut && p.t <= a.fin && (a.type === 'flood' || a.sources[0].ip === p.c)); return a ? (a.type === 'scan' ? 1 : 2) : 0; };
    return {
      paquets: this.n, ignores: this.ignores, duree: this.n ? this.fin - this.debut : 0, depart: this.debut, alertes,
      frise: { pas: this.pas, barres: Array.from(this.barres, v => v || 0) },
      traces: this.traces.map(p => ({ t: p.t, sp: p.sp, cp: p.cp, c: p.c, rep: p.rep, type: type(p) })),
      machines: [...this.machines].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([ip, n]) => ({ ip, n })), nbMachines: this.machines.size,
    };
  }
}
