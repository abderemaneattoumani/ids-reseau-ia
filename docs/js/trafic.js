/*
 * Dessin du trafic. Au centre, le serveur visé. L'anneau représente ses 65 536 ports.
 * Un trait part du port du client (au loin) et arrive sur le port visé (sur l'anneau).
 * Une connexion normale fait un fil, un balayage un éventail, une inondation un entonnoir.
 */
const TEINTES = ['84,214,196', '255,193,94', '255,92,108'];
const TOUR = Math.PI * 2;

export function trafic(canvas, cadrer) {
  const x = canvas.getContext('2d');
  let l, h, px, traces = [], boucle = 0, fini = true, rebatir = () => {};

  const place = p => {
    const c = cadrer(l, h);
    // échelle logarithmique : les ports courants (0 à 1 023) occupent plus de la moitié de l'anneau
    const a = Math.log2(p.sp + 1) / 16 * TOUR - Math.PI * 0.5 + (p.sp % 7) * 0.004;
    let g = 0; for (const s of p.c) g = (g * 31 + s.charCodeAt(0)) >>> 0;
    const b = ((g % 1000) / 1000 + p.cp / 65536) * TOUR, loin = c.r * (2.7 + ((p.cp * 7) % 23) / 40);
    let e = (a - b) % TOUR; if (e > Math.PI) e -= TOUR; if (e < -Math.PI) e += TOUR; // par le plus court chemin, sans traverser le serveur
    const m = b + e * 0.62;
    return { x1: c.x + Math.cos(b) * loin, y1: c.y + Math.sin(b) * loin, x2: c.x + Math.cos(a) * c.r, y2: c.y + Math.sin(a) * c.r, cx: c.x + Math.cos(m) * c.r * 1.75, cy: c.y + Math.sin(m) * c.r * 1.75 };
  };
  const point = (q, t) => { const u = 1 - t; return [u * u * q.x1 + 2 * u * t * q.cx + t * t * q.x2, u * u * q.y1 + 2 * u * t * q.cy + t * t * q.y2]; };

  /* Le cadran : graduations des ports, puis vers l'intérieur une barre par groupe de ports, selon les paquets reçus. */
  const CASES = 144;
  let barres = [], recus = 0, total = 0;
  const vider = () => { barres = Array.from({ length: CASES }, () => [0, 0, 0]); recus = 0; };
  const compter = p => { barres[Math.min(CASES - 1, Math.floor(Math.log2(p.sp + 1) / 16 * CASES))][p.type]++; recus++; };
  vider();
  function anneau() {
    const c = cadrer(l, h), polaire = (a, r) => [c.x + Math.cos(a) * r, c.y + Math.sin(a) * r], HAUT = -Math.PI / 2;
    x.lineWidth = 1;
    for (const k of [1.45, 1.9, 2.35]) { x.strokeStyle = `rgba(127,214,214,${0.17 - k * 0.05})`; x.beginPath(); x.arc(c.x, c.y, c.r * k, 0, TOUR); x.stroke(); }
    x.fillStyle = '#062026'; x.beginPath(); x.arc(c.x, c.y, c.r, 0, TOUR); x.fill();
    x.strokeStyle = 'rgba(127,214,214,.7)'; x.lineWidth = 1.5; x.beginPath(); x.arc(c.x, c.y, c.r, 0, TOUR); x.stroke();
    const max = Math.log(1 + Math.max(8, ...barres.map(b => b[0] + b[1] + b[2]))), creux = c.r * 0.5, fond = c.r * 0.94, larg = TOUR * fond / CASES * 0.62;
    x.lineCap = 'butt';
    barres.forEach((b, i) => {
      const n = b[0] + b[1] + b[2], a = HAUT + (i + 0.5) / CASES * TOUR, t = b[2] >= b[1] && b[2] >= b[0] ? 2 : b[1] >= b[0] ? 1 : 0;
      const fin = n ? fond - (fond - creux) * Math.log(1 + n) / max : fond - 3;
      x.strokeStyle = n ? `rgb(${TEINTES[t]})` : 'rgba(127,214,214,.28)'; x.lineWidth = larg;
      x.beginPath(); x.moveTo(...polaire(a, fond)); x.lineTo(...polaire(a, fin)); x.stroke();
    });
    x.textAlign = 'center'; x.textBaseline = 'middle';
    x.fillStyle = '#eafcfb'; x.font = `600 ${Math.round(c.r * 0.27)}px 'Mona Sans',sans-serif`;
    x.fillText((total ? Math.round(recus / Math.max(traces.length, 1) * total) : 0).toLocaleString('fr-FR').replaceAll('\u202f', '\u00a0'), c.x, c.y - c.r * 0.04);
    x.fillStyle = '#a3c9cb'; x.font = `500 ${Math.max(13, Math.round(c.r * 0.1))}px 'Mona Sans',sans-serif`; x.fillText('paquets', c.x, c.y + c.r * 0.17);
    x.font = "560 14px 'Mona Sans',sans-serif";
    for (const s of [22, 80, 443, 3306]) {
      const a = Math.log2(s + 1) / 16 * TOUR + HAUT;
      x.strokeStyle = '#eafcfb'; x.lineWidth = 2; x.beginPath(); x.moveTo(...polaire(a, c.r)); x.lineTo(...polaire(a, c.r + 9)); x.stroke();
      const [tx, ty] = polaire(a, c.r + 24); x.fillStyle = '#eafcfb'; x.strokeStyle = '#04161a'; x.lineWidth = 5; x.lineJoin = 'round'; x.strokeText(s, tx, ty); x.fillText(s, tx, ty);
    }
  }
  function trait(p, force) {
    const q = p.q; x.strokeStyle = `rgba(${TEINTES[p.type]},${force})`; x.lineWidth = 1;
    x.beginPath(); x.moveTo(q.x1, q.y1); x.quadraticCurveTo(q.cx, q.cy, q.x2, q.y2); x.stroke();
  }
  /* Un chemin déjà tracé 3 fois ne l'est plus : sinon une longue conversation devient blanche. */
  let poses = new Map(), forces = [0.3, 0.3, 0.3];
  const neuf = p => { const k = `${p.c} ${p.cp} ${p.sp}`, n = poses.get(k) || 0; poses.set(k, n + 1); return n < 3; };
  function preparer() {
    const s = [new Set(), new Set(), new Set()];
    traces.forEach(p => { p.q = place(p); s[p.type].add(`${p.c} ${p.cp} ${p.sp}`); });
    forces = s.map(e => Math.max(0.05, Math.min(0.32, 45 / Math.max(e.size, 1)))); poses = new Map();
  }
  let calque;
  function figer() {
    x.setTransform(px, 0, 0, px, 0, 0); x.clearRect(0, 0, l, h); x.globalCompositeOperation = 'lighter';
    preparer(); vider(); traces.forEach(p => { compter(p); if (neuf(p)) trait(p, forces[p.type]); });
    x.globalCompositeOperation = 'source-over'; anneau();
  }
  function taille() {
    l = canvas.clientWidth; h = canvas.clientHeight; px = Math.min(devicePixelRatio || 1, 2);
    canvas.width = l * px; canvas.height = h * px;
    if (fini) figer(); else rebatir();
  }
  new ResizeObserver(taille).observe(canvas);

  return {
    vider() { cancelAnimationFrame(boucle); fini = true; traces = []; total = 0; figer(); },
    /* Rejoue les paquets dans l'ordre. `suivre` reçoit la position, pour le compteur. */
    jouer(liste, duree, paquets, suivre) {
      cancelAnimationFrame(boucle); traces = liste; total = paquets; vider(); fini = false;
      const vol = 650, debut = performance.now(), n = liste.length;
      let pose = 0, y;
      const poser = p => {
        if (!neuf(p)) return;
        const q = p.q; y.strokeStyle = `rgba(${TEINTES[p.type]},${forces[p.type]})`;
        y.beginPath(); y.moveTo(q.x1, q.y1); y.quadraticCurveTo(q.cx, q.cy, q.x2, q.y2); y.stroke();
      };
      rebatir = () => { // au départ, et si l'écran tourne ou change de taille pendant la lecture
        preparer();
        calque = document.createElement('canvas'); calque.width = canvas.width; calque.height = canvas.height;
        y = calque.getContext('2d'); y.setTransform(px, 0, 0, px, 0, 0); y.globalCompositeOperation = 'lighter';
        for (let i = 0; i < pose; i++) poser(liste[i]);
      };
      rebatir();
      return new Promise(ok => {
        boucle = requestAnimationFrame(function pas(t) {
          const e = Math.max(0, t - debut), tete = Math.min(n, Math.ceil(e / duree * n));
          while (pose < tete && e - pose / n * duree > vol) {
            compter(liste[pose]); poser(liste[pose++]);
          }
          x.setTransform(1, 0, 0, 1, 0, 0); x.clearRect(0, 0, canvas.width, canvas.height); x.drawImage(calque, 0, 0);
          x.setTransform(px, 0, 0, px, 0, 0); x.globalCompositeOperation = 'lighter';
          const saut = Math.max(1, Math.ceil((tete - pose) / 260));
          const vus = new Map();
          for (let i = pose; i < tete; i += saut) {
            const p = liste[i], k = `${p.c} ${p.cp} ${p.sp}`, d = vus.get(k) || 0;
            if (d > 5) continue; // au-delà, les points se confondent en un trait blanc
            vus.set(k, d + 1);
            const u = Math.min(1, (e - i / n * duree) / vol), v = p.rep ? 1 - u : u, [ax, ay] = point(p.q, v), [bx, by] = point(p.q, Math.max(0, Math.min(1, v + (p.rep ? 0.12 : -0.12))));
            x.strokeStyle = `rgba(${TEINTES[p.type]},.9)`; x.lineWidth = 2; x.lineCap = 'round'; x.beginPath(); x.moveTo(bx, by); x.lineTo(ax, ay); x.stroke();
          }
          x.globalCompositeOperation = 'source-over'; anneau();
          suivre(pose / n);
          if (pose < n) boucle = requestAnimationFrame(pas); else { fini = true; figer(); ok(); }
        });
      });
    },
    get fini() { return fini; },
  };
}
