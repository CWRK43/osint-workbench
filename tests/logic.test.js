'use strict';
const assert = require('assert');
const app = require('../app.js');
let passed = 0;
function ok(name, fn) { return Promise.resolve().then(fn).then(() => { passed++; console.log('ok -', name); }); }

function sampleCase(hash) {
  return {
    id: 'case-1', title: 'T', question: 'Q?', authorizedTarget: 'own brand',
    status: 'open', createdAt: '2026-12-22T00:00:00.000Z',
    entities: [
      { id: 'e1', type: 'username', label: 'alice_dev', notes: '' },
      { id: 'e2', type: 'username', label: 'alice.dev', notes: '' }
    ],
    links: [{ id: 'l1', fromId: 'e1', toId: 'e2', relation: 'same operator?',
              source: 'public profiles', signals: ['same_username', 'same_avatar'] }],
    evidence: [{ id: 'ev1', url: 'https://example.com/profile',
                 capturedAt: '2026-12-22T01:00:00.000Z', method: 'manual_note',
                 observation: 'same avatar', interpretation: 'possibly same person',
                 limitation: 'avatar may be copied', hash }]
  };
}

(async () => {
  await ok('confidence: no signals stays weak (skeptical prior)', () => {
    const c = app.computeConfidence([]);
    assert(c.score < 35 && c.band === 'weak', JSON.stringify(c));
  });
  await ok('confidence: same username alone is not proof', () => {
    const c = app.computeConfidence(['same_username']);
    assert(c.score <= 50, 'score ' + c.score);
  });
  await ok('confidence: strong corroboration rises but never reaches certainty', () => {
    const all = Object.keys(app.SIGNALS).filter(k => app.SIGNALS[k].weight > 0);
    const c = app.computeConfidence(all);
    assert(c.score >= 85 && c.score < 100 && c.probability <= 0.99, JSON.stringify(c));
  });
  await ok('confidence: negative signals pull score down; duplicates/unknown ignored', () => {
    const a = app.computeConfidence(['same_username', 'same_avatar']);
    const b = app.computeConfidence(['same_username', 'same_username', 'bogus', 'conflicting_details']);
    assert(b.score < a.score);
    assert.strictEqual(app.computeConfidence(['same_username', 'same_username']).score,
                       app.computeConfidence(['same_username']).score);
  });
  await ok('confidence: reasons are transparent and sorted by impact', () => {
    const c = app.computeConfidence(['same_username', 'cross_link']);
    assert.strictEqual(c.reasons[0].key, 'cross_link');
    assert.strictEqual(c.reasons.length, 2);
  });
  await ok('hash: SHA-256 of canonical evidence is stable and content-sensitive', async () => {
    const ev = sampleCase('').evidence[0];
    const h1 = await app.sha256Hex(app.canonicalEvidence(ev));
    const h2 = await app.sha256Hex(app.canonicalEvidence({ ...ev }));
    const h3 = await app.sha256Hex(app.canonicalEvidence({ ...ev, observation: 'changed' }));
    assert(/^[0-9a-f]{64}$/.test(h1) && h1 === h2 && h1 !== h3);
  });
  await ok('import: valid single-case export accepted, hashes verify', async () => {
    const ev = sampleCase('').evidence[0];
    const hash = await app.sha256Hex(app.canonicalEvidence(ev));
    const text = JSON.stringify({ schemaVersion: 1, case: sampleCase(hash) });
    const v = app.validateImportText(text);
    assert(v.ok, v.errors.join(';'));
    assert.strictEqual(await app.verifyCaseHashes(v.cases), true);
  });
  await ok('import: tampered evidence fails hash verification', async () => {
    const ev = sampleCase('').evidence[0];
    const hash = await app.sha256Hex(app.canonicalEvidence(ev));
    const c = sampleCase(hash);
    c.evidence[0].observation = 'forged after hashing';
    const v = app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c }));
    assert(v.ok);
    assert.strictEqual(await app.verifyCaseHashes(v.cases), false);
  });
  await ok('import hostile: garbage, wrong schema, oversized rejected', () => {
    assert(!app.validateImportText('not json').ok);
    assert(!app.validateImportText('{"schemaVersion":99}').ok);
    assert(!app.validateImportText('x'.repeat(app.MAX_IMPORT_BYTES + 1)).ok);
    assert(!app.validateImportText(null).ok);
    assert(!app.validateImportText('[]').ok);
  });
  await ok('import hostile: bad types, refs, signals, urls, duplicates rejected', async () => {
    const ev = sampleCase('').evidence[0];
    const hash = await app.sha256Hex(app.canonicalEvidence(ev));
    const mutations = [
      c => { c.entities[0].type = 'spaceship'; },
      c => { c.links[0].toId = 'ghost'; },
      c => { c.links[0].signals = ['mind_reading']; },
      c => { c.evidence[0].url = 'javascript:alert(1)'; },
      c => { c.evidence[0].hash = 'ZZZ'; },
      c => { c.entities.push({ id: 'e1', type: 'person', label: 'dup', notes: '' }); },
      c => { c.status = 'whatever'; },
      c => { c.title = 'x'.repeat(5000); },
      c => { c.links[0].toId = 'e1'; },
      c => { c.entities = 'nope'; }
    ];
    for (const m of mutations) {
      const c = sampleCase(hash); m(c);
      const v = app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c }));
      assert(!v.ok, 'mutation should be rejected');
    }
  });
  await ok('url validation: only http/https', () => {
    assert(app.isValidUrl('https://example.com/x'));
    assert(app.isValidUrl('http://example.com'));
    assert(!app.isValidUrl('javascript:alert(1)'));
    assert(!app.isValidUrl('data:text/html,hi'));
    assert(!app.isValidUrl(''));
  });
  await ok('graph layout: finite distinct positions', () => {
    const ents = Array.from({ length: 8 }, (_, i) => ({ id: 'e' + i }));
    const pos = app.layoutGraph(ents, 640, 420);
    assert.strictEqual(pos.length, 8);
    pos.forEach(p => assert(isFinite(p.x) && isFinite(p.y)));
    assert.strictEqual(new Set(pos.map(p => p.x.toFixed(1) + ',' + p.y.toFixed(1))).size, 8);
    assert.strictEqual(app.layoutGraph([{ id: 'a' }], 640, 420)[0].x, 320);
  });
  await ok('report: claims sorted by confidence with bands and reasons', () => {
    const c = sampleCase('a'.repeat(64));
    c.links.push({ id: 'l2', fromId: 'e2', toId: 'e1', relation: 'weak guess',
                   source: 'hunch', signals: [] });
    const r = app.buildReport(c);
    assert(r.claims[0].score > r.claims[1].score);
    assert(r.claims[0].band && r.claims[0].reasons.length === 2);
    assert.strictEqual(r.evidence.length, 1);
  });
  await ok('i18n: EN/FA key parity, all dynamic labels present', () => {
    const en = Object.keys(app.STRINGS.en).sort(), fa = Object.keys(app.STRINGS.fa).sort();
    assert.deepStrictEqual(fa, en);
    for (const lang of ['en', 'fa']) {
      for (const k of Object.keys(app.SIGNALS)) assert(app.STRINGS[lang]['sig_' + k], lang + ' sig_' + k);
      for (const tp of app.ENTITY_TYPES) assert(app.STRINGS[lang]['type_' + tp]);
      for (const m of app.EVIDENCE_METHODS) assert(app.STRINGS[lang]['method_' + m]);
      for (const s of app.CASE_STATUSES) assert(app.STRINGS[lang]['status_' + s]);
      for (const b of ['weak', 'moderate', 'strong', 'very_strong']) assert(app.STRINGS[lang]['band_' + b]);
      for (const k of en) assert(app.STRINGS[lang][k].trim().length > 0, lang + ' empty ' + k);
    }
  });

  await ok('pivot username: validation, urls, honest classification', () => {
    assert(app.validateUsername('alice_dev-1.2'));
    assert(!app.validateUsername('a b')); assert(!app.validateUsername('../etc'));
    assert(!app.validateUsername('')); assert(!app.validateUsername('x'.repeat(65)));
    const urls = app.usernameProfileUrls('alice');
    assert(urls.length >= 12 && urls[0].url === 'https://github.com/alice');
    assert(urls[0].checkUrl.includes('api.github.com'));
    assert.strictEqual(app.classifyProfileStatus(200), 'found');
    assert.strictEqual(app.classifyProfileStatus(404), 'not_found');
    assert.strictEqual(app.classifyProfileStatus(403), 'unknown');
    assert.strictEqual(app.classifyProfileStatus(0), 'unknown');
  });
  await ok('pivot domain: normalization and hostile inputs', () => {
    assert.strictEqual(app.normalizeDomain('HTTPS://Example.COM/path'), 'example.com');
    assert.strictEqual(app.normalizeDomain('sub.example.co.uk.'), 'sub.example.co.uk');
    for (const bad of ['', 'localhost', '-bad.com', 'a..com', 'exa mple.com', 'example.123', null, 42])
      assert.strictEqual(app.normalizeDomain(bad), null, String(bad));
  });
  await ok('pivot domain: DoH/RDAP/crt.sh parsing with junk tolerance', () => {
    const doh = app.parseDohResponse({ Answer: [
      { name: 'example.com.', type: 1, TTL: 300, data: '93.184.216.34' },
      { name: 'example.com.', type: 15, TTL: 300, data: '10 mail.example.com.' },
      { name: 'x', type: 16, data: '"v=spf1 -all"' }, { bad: true }, null ] });
    assert.strictEqual(doh.length, 3);
    assert.strictEqual(doh[0].type, 'A'); assert.strictEqual(doh[2].data, 'v=spf1 -all');
    assert.deepStrictEqual(app.parseDohResponse(null), []);
    assert.deepStrictEqual(app.parseDohResponse({ Answer: 'nope' }), []);
    const rdap = app.parseRdap({ status: ['active'],
      nameservers: [{ ldhName: 'NS1.EXAMPLE.COM' }],
      events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
               { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' }],
      entities: [{ roles: ['registrar'], vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'Example Registrar Inc.']]] }] });
    assert.strictEqual(rdap.registrar, 'Example Registrar Inc.');
    assert(rdap.created.startsWith('1995') && rdap.nameservers[0] === 'ns1.example.com');
    assert.deepStrictEqual(app.parseRdap('junk').status, []);
    const subs = app.parseCrtSh([
      { name_value: 'www.example.com\n*.api.example.com' },
      { name_value: 'www.example.com' }, { name_value: 'evil.other.com' }, null, {} ], 'example.com');
    assert.deepStrictEqual(subs, ['api.example.com', 'www.example.com']);
  });
  await ok('pivot email: validation; password range k-anonymity parsing', async () => {
    assert.deepStrictEqual(app.validateEmail(' Alice@Example.COM '),
      { email: 'alice@example.com', domain: 'example.com' });
    for (const bad of ['nope', 'a@b', 'a..b@example.com', '@example.com', 'a@example', null])
      assert.strictEqual(app.validateEmail(bad), null, String(bad));
    const h = await app.sha1Hex('password');
    assert.strictEqual(h, '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
    const body = '0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n' + h.slice(5) + ':12345\nFFFF:0';
    assert.strictEqual(app.parsePwnedRange(body, h.slice(5)), 12345);
    assert.strictEqual(app.parsePwnedRange(body, 'ABCDE'), 0);
    assert.strictEqual(app.parsePwnedRange(null, 'x'), 0);
  });
  await ok('pivot fetch: timeout and error propagate honestly', async () => {
    const slow = () => new Promise(r => setTimeout(() => r({ ok: true }), 200));
    await assert.rejects(app.fetchWithTimeout('https://x', {}, 20, slow), /timeout/);
    const boom = () => Promise.reject(new Error('cors blocked'));
    await assert.rejects(app.fetchWithTimeout('https://x', {}, 1000, boom), /cors/);
    const fast = () => Promise.resolve({ ok: true, status: 200 });
    assert.strictEqual((await app.fetchWithTimeout('https://x', {}, 1000, fast)).status, 200);
  });
  await ok('pivot file: EXIF GPS + make/model parsed locally; junk safe', async () => {
    // Build minimal little-endian TIFF in JPEG APP1: IFD0 Make + GPS pointer.
    const buf = new ArrayBuffer(400); const v = new DataView(buf);
    const u8 = new Uint8Array(buf);
    v.setUint16(0, 0xFFD8); v.setUint16(2, 0xFFE1);
    const tiff = 10; // after SOI(2)+marker(2)+len(2)+'Exif\0\0'(6) -> wait: 2+2+2+6=12
    // redo layout precisely:
    u8.fill(0);
    v.setUint16(0, 0xFFD8); v.setUint16(2, 0xFFE1); v.setUint16(4, 300);
    u8.set([0x45,0x78,0x69,0x66,0,0], 6); // Exif\0\0
    const T = 12;
    v.setUint16(T, 0x4949, true); v.setUint16(T + 2, 42, true); v.setUint32(T + 4, 8, true);
    // IFD0 at T+8: 2 entries (Make ascii offset, GPS pointer)
    v.setUint16(T + 8, 2, true);
    let e = T + 10;
    v.setUint16(e, 0x010F, true); v.setUint16(e + 2, 2, true); v.setUint32(e + 4, 6, true);
    v.setUint32(e + 8, 100, true); // value at T+100
    u8.set([84,101,115,116,67,0], T + 100); // TestC\0
    e += 12;
    v.setUint16(e, 0x8825, true); v.setUint16(e + 2, 4, true); v.setUint32(e + 4, 1, true);
    v.setUint32(e + 8, 50, true); // GPS IFD at T+50
    // GPS IFD: latRef N, lat 35/1 41/1 30/1, lonRef E, lon 51/1 25/1 0/1
    const G = T + 50;
    v.setUint16(G, 4, true);
    const entries = [
      [1, 2, 2, null, 'N'], [2, 5, 3, 150, null], [3, 2, 2, null, 'E'], [4, 5, 3, 180, null]
    ];
    entries.forEach(([tag, type, count, off, ch], i) => {
      const en = G + 2 + i * 12;
      v.setUint16(en, tag, true); v.setUint16(en + 2, type, true); v.setUint32(en + 4, count, true);
      if (ch) u8[en + 8] = ch.charCodeAt(0); else v.setUint32(en + 8, off, true);
    });
    [[35,1],[41,1],[30,1]].forEach(([n,d],i)=>{ v.setUint32(T+150+i*8,n,true); v.setUint32(T+154+i*8,d,true); });
    [[51,1],[25,1],[0,1]].forEach(([n,d],i)=>{ v.setUint32(T+180+i*8,n,true); v.setUint32(T+184+i*8,d,true); });
    const meta = app.parseExif(buf);
    assert.strictEqual(meta.tags.Make, 'TestC');
    assert(meta.gps && Math.abs(meta.gps.lat - 35.691667) < 0.001, JSON.stringify(meta));
    assert(meta.gps && Math.abs(meta.gps.lon - 51.416667) < 0.001);
    assert.deepStrictEqual(app.parseExif(new ArrayBuffer(10)).tags, {});
    assert.deepStrictEqual(app.parseExif(new Uint8Array([1,2,3]).buffer).tags, {});
    const hash = await app.sha256BytesHex(buf);
    assert(/^[0-9a-f]{64}$/.test(hash));
  });
  await ok('pivot file: PNG text chunk parsed', () => {
    const text = 'Author\0Alice Analyst';
    const buf = new ArrayBuffer(8 + 12 + text.length + 12);
    const v = new DataView(buf); const u8 = new Uint8Array(buf);
    u8.set([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A], 0);
    v.setUint32(8, text.length);
    u8.set([116,69,88,116], 12); // tEXt
    for (let i = 0; i < text.length; i++) u8[16 + i] = text.charCodeAt(i);
    const meta = app.parseExif(buf);
    assert.strictEqual(meta.tags.Author, 'Alice Analyst');
  });
  await ok('import: local-file evidence url accepted, javascript still rejected', async () => {
    const ev = { id: 'ev9', url: 'local-file:photo.jpg', capturedAt: '2026-12-22T01:00:00.000Z',
      method: 'file', observation: 'EXIF', interpretation: '', limitation: 'editable', hash: '' };
    ev.hash = await app.sha256Hex(app.canonicalEvidence(ev));
    const c = sampleCase(ev.hash); c.evidence = [ev];
    assert(app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c })).ok);
    c.evidence[0] = { ...ev, url: 'javascript:alert(1)' };
    assert(!app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c })).ok);
  });

  await ok('regression: ghost refs, empty import, edge usernames/emails rejected', async () => {
    const ev = sampleCase('').evidence[0];
    const hash = await app.sha256Hex(app.canonicalEvidence(ev));
    for (const ghost of ['__proto__', 'constructor', 'toString']) {
      const c = sampleCase(hash); c.links[0].toId = ghost;
      assert(!app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c })).ok, ghost);
    }
    assert(!app.validateImportText('{"schemaVersion":1,"cases":[]}').ok);
    const c2 = sampleCase(hash); c2.links[0].signals = ['same_username', 'same_username'];
    assert(!app.validateImportText(JSON.stringify({ schemaVersion: 1, case: c2 })).ok);
    assert(!app.validateUsername('.')); assert(!app.validateUsername('-x')); assert(!app.validateUsername('x.'));
    assert.strictEqual(app.validateEmail('.a@example.com'), null);
    assert.strictEqual(app.validateEmail('a.@example.com'), null);
    assert(!app.isValidUrl('https://user:pass@example.com/'));
    // same username alone now weak, not moderate
    assert(app.computeConfidence(['same_username']).band === 'weak');
  });
  console.log('\n' + passed + ' tests passed');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
