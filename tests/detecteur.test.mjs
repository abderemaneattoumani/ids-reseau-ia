import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { paquets } from '../docs/js/lecture.js';
import { Detecteur, juger } from '../docs/js/detecteur.js';

const foret = JSON.parse(readFileSync(new URL('../docs/model/foret.json', import.meta.url)));
const labo = new Blob([readFileSync(new URL('../Datasets/dataset_sample.csv', import.meta.url))]);
async function lancer(blob) { const d = new Detecteur(foret); for await (const p of paquets(blob)) d.ajouter(p); return d.bilan(); }

/* Fabrique de vraies trames Ethernet/IPv4/TCP */
function trame([a, ap, b, bp, taille, dr], garde = 60) {
  const u = new Uint8Array(Math.min(taille, garde)), v = new DataView(u.buffer);
  v.setUint16(12, 0x0800); v.setUint8(14, 0x45); v.setUint16(16, taille - 14); v.setUint8(22, 64); v.setUint8(23, 6);
  a.split('.').forEach((x, i) => v.setUint8(26 + i, +x)); b.split('.').forEach((x, i) => v.setUint8(30 + i, +x));
  v.setUint16(34, ap); v.setUint16(36, bp); v.setUint8(46, 0x50); v.setUint8(47, dr);
  return u;
}
function pcap(l, le = true) {
  const m = [], e = new DataView(new ArrayBuffer(24));
  e.setUint32(0, 0xa1b2c3d4, le); e.setUint32(16, 65535, le); e.setUint32(20, 1, le); m.push(e.buffer);
  l.forEach((p, i) => { const t = trame(p), h = new DataView(new ArrayBuffer(16)); h.setUint32(0, 1000 + Math.floor(i / 100), le); h.setUint32(4, (i % 100) * 1e4, le); h.setUint32(8, t.length, le); h.setUint32(12, p[4], le); m.push(h.buffer, t); });
  return new Blob(m);
}
function pcapng(l) {
  const bloc = (type, corps) => { const n = 12 + corps.byteLength, u = new Uint8Array(n), v = new DataView(u.buffer); v.setUint32(0, type, true); v.setUint32(4, n, true); u.set(new Uint8Array(corps), 8); v.setUint32(n - 4, n, true); return u; };
  const shb = new DataView(new ArrayBuffer(16)); shb.setUint32(0, 0x1a2b3c4d, true); shb.setUint16(4, 1, true);
  const idb = new DataView(new ArrayBuffer(8)); idb.setUint16(0, 1, true);
  return new Blob([bloc(0x0a0d0d0a, shb.buffer), bloc(1, idb.buffer), ...l.map((p, i) => {
    const t = trame(p), u = new Uint8Array(20 + ((t.length + 3) & ~3)), v = new DataView(u.buffer), us = 1e9 + i * 1e4;
    v.setUint32(4, Math.floor(us / 2 ** 32), true); v.setUint32(8, us % 2 ** 32, true); v.setUint32(12, t.length, true); v.setUint32(16, p[4], true); u.set(t, 20);
    return bloc(6, u.buffer); })]);
}
const SYN = 2, SA = 18, ACK = 16, RST = 20, V = '172.16.4.9';
const scan = Array.from({ length: 800 }, (_, i) => [['203.0.113.7', 51000, V, i + 1, 58, SYN], [V, i + 1, '203.0.113.7', 51000, 54, RST]]).flat();
const flood = Array.from({ length: 2000 }, (_, i) => [`198.51.${i % 250}.${(i * 7) % 250 + 1}`, 1024 + ((i * 7919) % 60000), V, 443, 60, SYN]);
const web = Array.from({ length: 60 }, (_, k) => { const c = `192.0.2.${k + 1}`, p = 40000 + k * 13; return [[c, p, V, 443, 74, SYN], [V, 443, c, p, 74, SA], [c, p, V, 443, 66, ACK], ...Array.from({ length: 12 }, (_, i) => (i % 3 ? [V, 443, c, p, 1514, ACK] : [c, p, V, 443, 300 + i * 20, ACK]))]; }).flat();

test('la forêt répond comme scikit-learn', () => {
  const r = JSON.parse(readFileSync(new URL('reference.json', import.meta.url)));
  r.x.forEach((x, i) => juger(foret, x).forEach((v, k) => assert.ok(Math.abs(v - r.p[i][k]) < 0.01, `ligne ${i}`)));
});
test('vrais paquets du labo : le balayage puis l’inondation, et rien d’autre', async () => {
  const b = await lancer(labo);
  assert.equal(b.paquets, 1246);
  assert.deepEqual(b.alertes.map(a => a.type), ['scan', 'flood']);
  assert.equal(b.alertes[1].syn, false); // le CSV ne garde pas les drapeaux TCP : on n'affirme rien
  for (const a of b.alertes) { assert.equal(a.cible, '192.168.100.10'); assert.equal(a.sources[0].ip, '192.168.100.20'); }
});
for (const [nom, f] of [['pcap', pcap], ['pcap gros-boutiste', l => pcap(l, false)], ['pcapng', pcapng]]) {
  test(`${nom} : adresses, attaques et trafic normal`, async () => {
    const s = await lancer(f(scan)); assert.deepEqual(s.alertes.map(a => a.type), ['scan']);
    assert.equal(s.alertes[0].sources[0].ip, '203.0.113.7'); assert.equal(s.alertes[0].cible, V); assert.ok(s.alertes[0].ports >= 790);
    const d = await lancer(f(flood)); assert.deepEqual(d.alertes.map(a => a.type), ['flood']); assert.equal(d.alertes[0].port, 443); assert.ok(d.alertes[0].syn); assert.ok(d.alertes[0].nbSources > 200);
    assert.deepEqual((await lancer(f(web))).alertes, []);
  });
}
test('une attaque au milieu du trafic normal est isolée', async () => {
  const b = await lancer(pcap([...web, ...scan, ...web, ...web]));
  assert.deepEqual(b.alertes.map(a => a.type), ['scan']);
});
test('fichiers abîmés : un message clair, jamais de plantage', async () => {
  await assert.rejects(lancer(new Blob([])), /vide/);
  await assert.rejects(lancer(new Blob([new Uint8Array(400).fill(255)])), /Format/);
  await assert.rejects(lancer(new Blob(['a,b,c\n1,2,3'])), /colonnes/);
  const bon = new Uint8Array(await pcap(scan).arrayBuffer());
  assert.ok((await lancer(new Blob([bon.slice(0, 30001)]))).paquets > 300);
  let g = 5; const alea = () => (g = (g * 48271) % 2147483647);
  for (let k = 0; k < 150; k++) {
    for (const src of [bon, new Uint8Array(await pcapng(scan.slice(0, 60)).arrayBuffer())]) {
      const u = src.slice(0, 6000); for (let i = 0; i < 40; i++) u[24 + (alea() % (u.length - 24))] = alea() & 255;
      await lancer(new Blob([u])).catch(e => assert.match(e.message, /abîmé|Format/));
    }
  }
});
