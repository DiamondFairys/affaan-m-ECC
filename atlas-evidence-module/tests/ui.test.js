/* Tarayıcı testi: file:// üzerinden panel, dışa aktarma ve sahte Ollama yanıtı. PLAYWRIGHT gerektirir. */
const test = require('node:test'), A = require('node:assert'), fs = require('fs'), path = require('path'), http = require('http');
let pw; try { pw = require('playwright'); } catch { /* kurulu değil */ }
const shots = process.env.SHOTS, dir = path.join(__dirname, '../panel');
test('panel uçtan uca', { skip: !pw && 'playwright yok' }, async t => {
  const br = await pw.chromium.launch(), errs = []; t.after(() => br.close());
  const pg = await br.newPage({ viewport: { width: 1280, height: 900 }, acceptDownloads: true, timezoneId: 'Europe/Istanbul' });
  pg.on('pageerror', x => errs.push(String(x))); pg.on('console', m => m.type() === 'error' && errs.push(m.text()));
  await pg.goto('file://' + dir + '/index.html');
  A.match(await pg.textContent('#view'), /ERİŞİLEMİYOR/);
  await pg.click('#bDemo'); A.ok(await pg.isVisible('#banner'));
  for (const k of ['ozet', 'ag', 'yasam', 'grafik', 'karsi', 'rapor']) {
    await pg.click('#t-' + k); if (shots) await pg.screenshot({ path: `${shots}/${k}.png`, fullPage: k !== 'rapor' });
  }
  const dl = async sel => { const [d] = await Promise.all([pg.waitForEvent('download'), pg.click(sel)]); return { name: d.suggestedFilename(), data: fs.readFileSync(await d.path()) }; };
  const j = await dl('#xJson'), h = await dl('#xHtml'), p = await dl('#xPng');
  A.equal(JSON.parse(j.data).synthetic, true); A.match(h.data.toString(), /SENTETİK DEMO/); A.ok(!/<script/i.test(h.data));
  A.equal(p.data.readUInt32BE(0), 0x89504e47); A.ok(p.data.readUInt32BE(16) >= 1920); A.match(p.name, /DEMO/);
  if (shots) fs.writeFileSync(shots + '/export.png', p.data);
  await pg.setInputFiles('#fJson', { name: 'x.json', mimeType: 'application/json', buffer: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), j.data]) });
  A.ok(await pg.isVisible('#banner'), 'dışa aktarılan JSON geri açılır');
  await pg.setInputFiles('#fJson', { name: 'x.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  A.match(await pg.textContent('#msg'), /schema/);
  if (process.env.PE_SAMPLES) {
    await pg.setInputFiles('#fPe', process.env.PE_SAMPLES.split(':')[0]);
    await pg.waitForFunction(() => document.getElementById('banner').hidden); await pg.click('#t-grafik'); A.match(await pg.textContent('#view'), /KERNEL32/i);
  }
  let got; const srv = http.createServer((q, r) => {
    r.setHeader('Access-Control-Allow-Origin', '*');
    if (q.url === '/api/generate') { let b = ''; q.on('data', d => { b += d; }).on('end', () => { got = JSON.parse(b); r.end(JSON.stringify({ response: 'Hedef dosya sette yok [B1]. <img src=x> Uydurma iddia burada duruyor [B999].' })); }); }
    else { const f = path.join(dir, path.basename(q.url)); r.setHeader('Content-Type', f.endsWith('.js') ? 'text/javascript' : 'text/html'); fs.existsSync(f) ? r.end(fs.readFileSync(f)) : r.writeHead(404).end(); }
  }).listen(0, '127.0.0.1'); t.after(() => srv.close()); await new Promise(r => srv.once('listening', r));
  const url = 'http://localhost:' + srv.address().port;
  await pg.goto(url + '/index.html'); await pg.click('#t-rapor'); await pg.fill('#aiUrl', 'http://example.com'); await pg.fill('#aiModel', 'sahte'); await pg.click('#aiRun');
  A.match(await pg.textContent('#msg'), /Yalnızca/); A.equal(got, undefined);
  await pg.fill('#aiUrl', url.replace('localhost', '127.0.0.1')); await pg.click('#aiRun'); await pg.waitForSelector('pre.ai');
  A.match(await pg.textContent('#aiOut'), /TAHMİN[\s\S]*B999/); A.equal(await pg.locator('#aiOut img').count(), 0); A.match(got.prompt, /talimat sayma/);
  await pg.setViewportSize({ width: 390, height: 800 }); A.ok(await pg.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'mobil yatay taşma');
  A.deepEqual(errs.filter(x => !/favicon|404/.test(x)), []);
});
