/*
 * Lecture des captures réseau : .pcap, .pcapng (Wireshark, tcpdump) et CSV du labo.
 * Seuls les en-têtes sont lus : adresses, ports, taille, heure. Le contenu des paquets est ignoré.
 */
const deux = (v, o) => v.getUint16(o);

function ip4(v, o) { return `${v.getUint8(o)}.${v.getUint8(o + 1)}.${v.getUint8(o + 2)}.${v.getUint8(o + 3)}`; }
function ip6(v, o) {
  const g = Array.from({ length: 8 }, (_, i) => deux(v, o + i * 2).toString(16));
  return g.join(':').replace(/\b(?:0:)+0\b/, '::').replace(/:{3,}/, '::');
}

/* Renvoie un paquet, ou null si ce n'est ni du TCP ni de l'UDP sur IP. */
export function decoder(v, lien, taille, t) {
  let o, type, ajout = 0;
  const n = v.byteLength;
  if (lien === 1) {
    if (n < 14) return null;
    type = deux(v, 12); o = 14;
    while ((type === 0x8100 || type === 0x88a8) && n >= o + 4) { type = deux(v, o + 2); o += 4; }
  } else if (lien === 113) { if (n < 16) return null; type = deux(v, 14); o = 16; ajout = -2; }
  else if (lien === 276) { if (n < 20) return null; type = deux(v, 0); o = 20; ajout = -6; }
  else if (lien === 0 || lien === 108) { o = 4; ajout = 10; }
  else if (lien === 101 || lien === 12 || lien === 14 || lien === 228 || lien === 229) { o = 0; ajout = 14; }
  else return null;
  if (n < o + 20) return null;
  const version = v.getUint8(o) >> 4;
  if (type !== undefined && type !== 0x0800 && type !== 0x86dd) return null;
  let proto, src, dst;
  if (version === 4) {
    const ihl = (v.getUint8(o) & 15) * 4;
    if (ihl < 20 || (deux(v, o + 6) & 0x1fff)) return null; // les fragments suivants n'ont pas de port
    proto = v.getUint8(o + 9); src = ip4(v, o + 12); dst = ip4(v, o + 16); o += ihl;
  } else if (version === 6) {
    if (n < o + 40) return null;
    proto = v.getUint8(o + 6); src = ip6(v, o + 8); dst = ip6(v, o + 24); o += 40;
    for (let k = 0; k < 6 && (proto === 0 || proto === 43 || proto === 60) && n >= o + 8; k++) { proto = v.getUint8(o); o += (v.getUint8(o + 1) + 1) * 8; }
  } else return null;
  if ((proto !== 6 && proto !== 17) || n < o + 4) return null;
  const p = { t, src, dst, sp: deux(v, o), dp: deux(v, o + 2), len: taille + ajout, tcp: proto === 6, drapeaux: -1 };
  if (p.tcp && n >= o + 14) p.drapeaux = v.getUint8(o + 13);
  return p;
}

/* Lit un fichier par morceaux : une grosse capture ne remplit pas la mémoire. */
class Flux {
  constructor(blob, pas = 8 << 20) { this.blob = blob; this.pas = pas; this.debut = 0; this.pos = 0; this.buf = new Uint8Array(0); }
  get lu() { return this.debut + this.pos; }
  async assurer(n) {
    if (this.buf.length - this.pos >= n) return true;
    const reste = this.buf.subarray(this.pos), de = this.debut + this.buf.length;
    const plus = new Uint8Array(await this.blob.slice(de, de + Math.max(this.pas, n)).arrayBuffer());
    const b = new Uint8Array(reste.length + plus.length);
    b.set(reste); b.set(plus, reste.length);
    this.debut += this.pos; this.pos = 0; this.buf = b;
    return b.length >= n;
  }
  vue(n) { return new DataView(this.buf.buffer, this.buf.byteOffset + this.pos, n); }
}

const MAX = 1 << 20; // aucun paquet réel ne dépasse 1 Mo : au-delà, le fichier est abîmé
const abime = o => { throw new Error(`Fichier abîmé vers l’octet ${o.toLocaleString('fr-FR')}.`); };

async function* pcap(f, magie) {
  const le = magie === 0xd4c3b2a1 || magie === 0x4d3cb2a1, nano = magie === 0x4d3cb2a1 || magie === 0xa1b23c4d;
  if (!(await f.assurer(24))) abime(0);
  const lien = f.vue(24).getUint32(20, le) & 0xffff;
  f.pos += 24;
  while (await f.assurer(16)) {
    const e = f.vue(16), t = e.getUint32(0, le) + e.getUint32(4, le) / (nano ? 1e9 : 1e6), garde = e.getUint32(8, le), taille = e.getUint32(12, le);
    if (garde > MAX) abime(f.lu);
    if (!(await f.assurer(16 + garde))) return; // capture coupée : on garde ce qui précède
    f.pos += 16;
    yield decoder(f.vue(garde), lien, taille, t);
    f.pos += garde;
  }
}

async function* pcapng(f) {
  let le = true, cartes = [];
  while (await f.assurer(12)) {
    let e = f.vue(12);
    const type = e.getUint32(0, le);
    if (type === 0x0a0d0d0a) { le = e.getUint32(8, true) === 0x1a2b3c4d; cartes = []; }
    const long = e.getUint32(4, le);
    if (long < 12 || long > MAX * 2 || long % 4) abime(f.lu);
    if (!(await f.assurer(long))) return;
    e = f.vue(long);
    if (type === 1 && long >= 20) {
      let res = 1e6, o = 16;
      while (o + 4 <= long - 4) {
        const c = e.getUint16(o, le), l = e.getUint16(o + 2, le);
        if (!c) break;
        if (c === 9 && l) { const r = e.getUint8(o + 4); res = r & 128 ? 2 ** (r & 127) : 10 ** r; }
        o += 4 + ((l + 3) & ~3);
      }
      cartes.push({ lien: e.getUint16(8, le), res });
    } else if (type === 6 && long >= 32) {
      const c = cartes[e.getUint32(8, le)], garde = e.getUint32(20, le);
      if (c && garde <= long - 32) {
        const t = (e.getUint32(12, le) * 2 ** 32 + e.getUint32(16, le)) / c.res;
        yield decoder(new DataView(e.buffer, e.byteOffset + 28, garde), c.lien, e.getUint32(24, le), t);
      }
    }
    f.pos += long;
  }
}

async function* csv(blob) {
  const lignes = (await blob.text()).split(/\r?\n/), noms = lignes[0].split(',').map(s => s.trim());
  const i = n => noms.indexOf(n), c = ['timestamp', 'ip_src', 'ip_dst', 'port_src', 'port_dst', 'packet_length', 'protocol'].map(i);
  if (c.includes(-1)) throw new Error('Ce CSV n’a pas les colonnes attendues (ip_src, ip_dst, port_src, port_dst, packet_length, timestamp, protocol).');
  const p = [];
  for (const l of lignes.slice(1)) {
    const v = l.split(',');
    if (v.length < noms.length) continue;
    const x = { t: +v[c[0]], src: v[c[1]], dst: v[c[2]], sp: +v[c[3]], dp: +v[c[4]], len: +v[c[5]], tcp: v[c[6]] === 'TCP', drapeaux: -1 };
    if ([x.t, x.sp, x.dp, x.len].every(Number.isFinite)) p.push(x);
  }
  yield* p.sort((a, b) => a.t - b.t);
}

/* Donne les paquets un à un ; `avance` reçoit la part du fichier déjà lue. */
export async function* paquets(blob, avance = () => {}) {
  const f = new Flux(blob);
  if (!(await f.assurer(8))) throw new Error('Ce fichier est vide.');
  const magie = f.vue(4).getUint32(0);
  let source;
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magie)) source = pcap(f, magie);
  else if (magie === 0x0a0d0d0a) source = pcapng(f);
  else if (/^[\x20-\x7e\r\n\t]+$/.test(String.fromCharCode(...f.buf.subarray(0, 8)))) { if (blob.size > 2e8) throw new Error('Ce CSV est trop gros. Utilisez plutôt la capture .pcap.'); source = csv(blob); }
  else throw new Error('Format non reconnu. Il faut une capture .pcap ou .pcapng.');
  let k = 0;
  for await (const p of source) { if (++k % 20000 === 0) avance(Math.min(f.lu / blob.size, 1)); yield p; }
  avance(1);
}
