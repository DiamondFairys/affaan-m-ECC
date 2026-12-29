const test = require('node:test'), A = require('node:assert'), fs = require('fs');
const C = require('../panel/core.js'), G = require('../panel/charts.js'), demo = require('../panel/demo.js');
const ev = (events, network = [], x = {}) => C.normalize({ schema: C.SCHEMA, events, network, ...x });
const T = s => new Date(Date.parse('2026-01-01T00:00:00Z') + s * 1000).toISOString();

test('yanlış şema reddedilir, bozuk kayıt sayılır', () => {
  A.throws(() => C.normalize({}), /schema/);
  A.equal(ev([{ time: 'x', kind: 'start' }, { time: T(0), kind: 'yok' }]).skipped, 2);
});
test('aynı başlangıcı bildiren iki kaynak tek oturum olur', () => {
  const s = C.buildSessions(ev([{ time: T(0), kind: 'start', process: 'main.exe', pid: 5 }, { time: T(1), kind: 'start', process: 'MAIN.EXE', pid: 5 }, { time: T(60), kind: 'stop', process: 'main.exe', pid: 5 }]));
  A.equal(s.length, 1); A.equal(s[0].durationSec, 60); A.equal(s[0].refs.length, 3);
});
test('yeniden kullanılan PID ayrı oturumdur', () => {
  const s = C.buildSessions(ev([0, 100].flatMap(t => [{ time: T(t), kind: 'start', process: 'a.exe', pid: 5 }, { time: T(t + 10), kind: 'stop', process: 'a.exe', pid: 5 }])));
  A.equal(s.length, 2); A.deepEqual(s.map(x => x.durationSec), [10, 10]);
});
test('çökme ardından gelen kapanma sonucu değiştirmez; kesin bitiş yaklaşık olanı düzeltir', () => {
  const s = C.buildSessions(ev([{ time: T(0), kind: 'start', process: 'a.exe', pid: 1 }, { time: T(10), kind: 'crash', process: 'a.exe', pid: 1 }, { time: T(11), kind: 'stop', process: 'a.exe', pid: 1, tolSec: 2 }]));
  A.equal(s.length, 1); A.equal(s[0].end, 'crash'); A.equal(s[0].durationSec, 10);
});
test('başlangıcı olmayan bitiş için süre uydurulmaz', () => {
  A.equal(C.buildSessions(ev([{ time: T(0), kind: 'stop', process: 'a.exe', pid: 1 }]))[0].durationSec, null);
});
test('ağ: sıklık, yerel adres ve ölçülmemiş bayt', () => {
  const n = C.networkStats(ev([], [0, 30, 60].map(t => ({ firstSeen: T(t), process: 'a.exe', remote: '203.0.113.1', port: 443 })).concat({ firstSeen: T(5), process: 'a.exe', remote: '172.20.1.1', port: 1 })));
  A.equal(n.endpoints[0].medianGapSec, 30); A.equal(n.external, 3); A.equal(n.bytesOut, null);
  A.ok(!C.isLocal('172.32.0.1')); A.ok(C.isLocal('::ffff:10.0.0.1'));
});
test('Sysmon ve örneklemenin gördüğü aynı bağlantı bir kez sayılır', () => {
  const n = { process: 'a.exe', pid: 1, remote: '203.0.113.1', port: 443, localPort: 5000 };
  A.equal(ev([], [{ ...n, firstSeen: T(0), source: 'Sysmon/3' }, { ...n, firstSeen: T(1), lastSeen: T(9), source: 'örnek' }, { ...n, localPort: 5001, firstSeen: T(2), source: 'örnek' }]).network.length, 2);
});
test('boş kanıtta hedefler ERİŞİLEMİYOR, hiçbir hedef iddiası doğrulanmaz', () => {
  const f = C.findings(C.emptyEvidence());
  A.equal(f.filter(x => x.status === C.S.NOACCESS).length, 3); A.equal(f.filter(x => x.status === C.S.OK).length, 0);
});
test('yalnızca adla eşleşen kayıt DOĞRULANDI sayılmaz', () => {
  const f = C.findings(ev([{ time: T(0), kind: 'crash', process: 'main.exe', pid: 1, match: 'name' }]));
  A.ok(f.filter(x => x.area === 'Güvenilirlik').every(x => x.status === C.S.PART));
});
test('grafik: gözlenen ve statik bağlar ayrılır', () => {
  const g = C.buildGraph(C.normalize(demo(1)));
  A.ok(g.edges.some(x => x.type === 'load' && x.observed)); A.ok(g.edges.filter(x => x.type === 'import').every(x => !x.observed));
});
test('karşılaştırma farkları bulur', () => {
  const c = C.compare(C.normalize(demo(0)), C.normalize(demo(1)));
  A.deepEqual(c.endpointsAdded, ['Demo Launcher.exe → 192.0.2.44:80']); A.equal(c.files.find(f => f.name === 'DemoModule.dll').state, 'değişti');
});
test('kanıttaki HTML kaçışlanır', () => {
  const x = ev([{ time: T(0), kind: 'start', process: '<img src=x onerror=alert(1)>', pid: 1 }]);
  A.ok(!(G.lifecycleChart(x) + G.graphChart(x)).includes('<img'));
});
test('yapay zekâ: uydurma kod ve kaynaksız cümle yakalanır, adres yerel olmalı', () => {
  const r = C.checkCitations('Bu ifade kaynaksız ve yeterince uzun bir cümledir. Bu ifade kaynaklıdır ama uydurma [B99].', C.emptyEvidence());
  A.deepEqual(r.unknown, ['B99']); A.equal(r.uncited.length, 1);
  for (const u of ['https://example.com', 'http://localhost.evil.com', 'http://localhost@evil.com', 'file:///x']) A.equal(C.loopback(u), false, u);
  A.ok(C.loopback('http://127.0.0.1:11434'));
});
test('bozuk PE çökertmez', () => {
  A.throws(() => C.parsePE(new ArrayBuffer(10), 'x.exe'), /MZ/);
});
const samples = (process.env.PE_SAMPLES || '').split(':').filter(Boolean);
test('gerçek PE dosyaları okunur; rastgele bozulmada denetimsiz hata çıkmaz', { skip: !samples.length && 'PE_SAMPLES verilmedi' }, () => {
  for (const f of samples) {
    const b = fs.readFileSync(f), ab = b.buffer.slice(b.byteOffset, b.byteOffset + b.length), p = C.parsePE(ab, f);
    A.ok(p.imports.some(i => /kernel32/i.test(i.dll) && i.functions.length > 5), f);
    let seed = 1; const rnd = n => (seed = (seed * 48271) % 2147483647) % n;
    for (let i = 0; i < 150; i++) {
      const c = new Uint8Array(ab.slice(0, 2000 + rnd(b.length - 2000)));
      for (let k = 0; k < 20; k++) c[rnd(Math.min(c.length, 1024))] = rnd(256);
      try { C.parsePE(c.buffer, 'bozuk.exe'); } catch (x) { A.ok(/^bozuk\.exe: /.test(x.message), x.stack); }
    }
  }
});
