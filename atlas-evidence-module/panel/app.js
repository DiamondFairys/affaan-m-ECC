(function () {
  'use strict';
  const C = AtlasCore, G = AtlasCharts, e = C.esc, $ = id => document.getElementById(id);
  let ev = C.emptyEvidence(), other = null, ai = null, tab = 'ozet';
  const TABS = [['ozet', 'Özet'], ['ag', 'Ağ istatistikleri'], ['yasam', 'Yaşam döngüsü'], ['grafik', 'Bileşen grafiği'], ['karsi', 'Karşılaştırma'], ['rapor', 'Rapor']];
  const ICON = { [C.S.OK]: ['✓', '#53c556'], [C.S.PART]: ['~', '#fbb315'], [C.S.GUESS]: ['?', '#f18a59'], [C.S.NONE]: ['–', '#a6a6a6'], [C.S.NOACCESS]: ['⊘', '#a6a6a6'] };
  const tag = s => `<span class="tag"><span style="color:${ICON[s][1]}" aria-hidden="true">${ICON[s][0]}</span> [${s}]</span>`;
  const table = (head, rows) => rows.length ? `<div class="scroll"><table><thead><tr>${head.map(h => `<th scope="col"${h[0] === '#' ? ' class="n"' : ''}>${e(h.replace(/^#/, ''))}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map((c, i) => `<td${head[i][0] === '#' ? ' class="n"' : ''}>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : '<p class="muted">Kayıt yok.</p>';
  const refs = r => !r.length ? '–' : e(r.slice(0, 8).join(', ') + (r.length > 8 ? ` … (${r.length})` : ''));
  const dur = s => s === null ? '–' : s < 60 ? Math.round(s) + ' sn' : s < 3600 ? Math.round(s / 60) + ' dk' : (s / 3600).toFixed(1).replace('.', ',') + ' sa';
  const bytes = b => b === null ? 'ölçülmedi' : b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1).replace('.', ',') + ' KB' : (b / 1048576).toFixed(1).replace('.', ',') + ' MB';
  const stat = (v, l) => `<div class="stat"><b>${e(v)}</b><span>${e(l)}</span></div>`;
  const chart = (svg, name) => svg ? `<div class="row"><button data-png="${name}">Grafiği PNG kaydet</button></div><div class="chart">${svg}</div>` : '<p class="muted">Çizilecek kayıt yok. Kanıt dosyası açın.</p>';
  const KIND = { start: 'başlatma', stop: 'kapanma', crash: 'çökme', hang: 'yanıt vermeme', 'dotnet-error': '.NET hatası', load: 'modül yükleme', defender: 'Defender algılaması' };
  const END = { crash: 'Çökme', stop: 'Kapandı', unknown: 'Bitiş kaydı yok' };

  const findingsTable = () => table(['Kod', 'Durum', 'Alan', 'Bulgu', 'Kaynak', 'Kanıt'], C.findings(ev).map(f => [f.id, tag(f.status), e(f.area), e(f.text), e(f.source), refs(f.refs)]));
  const missingTable = () => table(['Kaynak veya araç', 'Durum', 'Açıklama'], C.missing(ev).map(m => [e(m.name), e(m.status), e(m.detail)]));
  const sessionTable = () => table(['Süreç', '#PID', 'Üst süreç', 'Başlangıç', 'Bitiş', '#Süre', 'Sonuç', 'Kanıt'], C.buildSessions(ev).map(s => [e(s.process), s.pid, e(s.parent || '–'), e(G.full(s.start)), e(G.full(s.stop)) + (s.stopTol ? ` (±${s.stopTol} sn)` : ''), dur(s.durationSec), END[s.end], refs(s.refs)]));
  const endpointTable = () => table(['Süreç', 'Uzak adres', '#Kapı', 'Ad ipucu', '#Bağlantı', '#Ortanca aralık', 'İlk', 'Son', '#Giden', '#Gelen', 'Kanıt'], C.networkStats(ev).endpoints.map(n => [e(n.process), e(n.remote) + (n.local ? ' (yerel)' : ''), n.port, e(n.hostHint || '–'), n.count, dur(n.medianGapSec), e(G.full(n.first)), e(G.full(n.last)), bytes(n.bytesOut), bytes(n.bytesIn), refs(n.refs)]));
  const evidenceTable = () => table(['Kod', 'Zaman', 'Tür', 'Süreç / bağlantı', 'Kaynak', 'Kayıt no'], ev.events.map(x => [x.id, e(G.full(x.time)), KIND[x.kind] || e(x.kind), e(x.process + (x.module ? ' → ' + x.module : '') + (x.detail ? ' · ' + x.detail : '')), e(x.source), e(x.recordId || '–')]).concat(ev.network.map(n => [n.id, e(G.full(n.firstSeen)), 'bağlantı', e(n.process + ' → ' + n.remote + ':' + n.port), e(n.source), e(n.recordId || '–')])));
  const peTable = () => table(['Dosya', 'Mimari', 'Tür', '#Bölüm', '#İçe', '#Dışa', 'PDB', 'SHA-256'], ev.pe.map(p => [e(p.name), e(p.machine), p.dotnet ? '.NET' : 'Yerel kod', p.sections.length, p.imports.length, p.exports.length, e(p.pdb ? C.base(p.pdb) : 'yok'), e(p.sha256)]));

  const VIEWS = {
    ozet() {
      const s = C.buildSessions(ev), n = C.networkStats(ev);
      return `<div class="stats">${stat(s.length, 'Süreç oturumu')}${stat(s.filter(x => x.end === 'crash').length, 'Çökme kaydı')}${stat(n.total, 'Bağlantı')}${stat(ev.pe.length, 'Statik okunan dosya')}</div>
      <section class="card"><h2>Bulgular</h2>${findingsTable()}</section><section class="card"><h2>Eksik kaynaklar ve gereksinimler</h2>${missingTable()}</section>`;
    },
    ag() {
      const n = C.networkStats(ev);
      return `<div class="stats">${stat(n.total, 'Bağlantı')}${stat(n.endpoints.length, 'Uç nokta')}${stat(bytes(n.bytesOut), 'Giden veri')}${stat(bytes(n.bytesIn), 'Gelen veri')}</div>
      <section class="card"><h2>Bağlantı sıklığı</h2>${chart(G.networkChart(ev), 'ag')}</section><section class="card"><h2>Uç noktalar</h2>${endpointTable()}</section>`;
    },
    yasam: () => `<section class="card"><h2>Zaman çizelgesi</h2>${chart(G.lifecycleChart(ev), 'yasam-dongusu')}</section><section class="card"><h2>Oturumlar</h2>${sessionTable()}</section>`,
    grafik: () => `<section class="card"><h2>Bağımlılık grafiği</h2>${chart(G.graphChart(ev), 'bilesen-grafigi')}</section><section class="card"><h2>Statik okunan dosyalar</h2>${peTable()}</section>
      <section class="card"><h2>İçe aktarılan işlevler</h2>${table(['Dosya', 'DLL', 'Sınıf', 'İşlevler'], ev.pe.flatMap(p => p.imports.map(i => [e(p.name), e(i.dll) + (i.delayed ? ' (gecikmeli)' : ''), e(C.category(i.dll)), e(i.functions.slice(0, 30).join(', ') + (i.functions.length > 30 ? ` … (${i.functions.length})` : ''))])))}</section>`,
    karsi() {
      const top = `<section class="card"><div class="row"><h2>Kayıtları karşılaştır</h2><label class="file">Eski kaydı seç<input id="fOld" type="file" accept=".json"></label></div><p class="muted">Açık olan kanıt dosyası yeni kayıt sayılır.</p></section>`;
      if (!other) return top;
      const c = C.compare(other, ev), li = (l, z) => l.length ? `<ul>${l.map(x => `<li>${e(x)}</li>`).join('')}</ul>` : `<p class="muted">${z}</p>`, d = v => v === null ? 'bilinmiyor' : v.toFixed(1).replace('.', ',') + ' gün';
      return top + `${other.synthetic ? '<p class="muted">Eski kayıt sentetik demo verisidir.</p>' : ''}<div class="stats">${stat(dur(c.medianA), 'Eski ortanca oturum')}${stat(dur(c.medianB), 'Yeni ortanca oturum')}${stat(d(c.daysA), 'Eski kapsam')}${stat(d(c.daysB), 'Yeni kapsam')}</div>
      <section class="card"><h2>Olay sayıları</h2>${table(['Olay', '#Eski', '#Yeni', '#Fark'], c.events.map(x => [e(x.process) + ': ' + (KIND[x.kind] || e(x.kind)), x.a, x.b, (x.b - x.a > 0 ? '+' : '') + (x.b - x.a)]))}<p class="muted">Kapsam süreleri veya kaynak durumları farklıysa sayılar doğrudan karşılaştırılamaz.</p></section>
      <section class="card"><h2>Kaynak durumları</h2>${table(['Kaynak', 'Eski', 'Yeni'], c.sources.map(s => [e(s.name), e(C.SRC[s.a] || s.a), e(C.SRC[s.b] || s.b)]))}</section>
      <section class="card"><h2>Uç noktalar</h2><h3>Yeni görülen</h3>${li(c.endpointsAdded, 'Yok.')}<h3>Artık görülmeyen</h3>${li(c.endpointsRemoved, 'Yok.')}</section>
      <section class="card"><h2>Dosyalar ve bağımlılıklar</h2>${table(['Dosya', 'Durum'], c.files.map(f => [e(f.name), f.state]))}<h3>Eklenen bağımlılıklar</h3>${li(c.importsAdded, 'Yok veya karşılaştırılamıyor.')}<h3>Kaldırılan bağımlılıklar</h3>${li(c.importsRemoved, 'Yok veya karşılaştırılamıyor.')}</section>`;
    },
    rapor: () => `<section class="card"><h2>Yerel yapay zekâ değerlendirmesi</h2><p class="muted">Bulgular bu bilgisayardaki Ollama'ya gönderilir. Başka adrese bağlantı engellidir. Model isteğe bağlıdır; aşağıdaki rapor modelsiz üretilir.</p>
      <div class="row"><label>Adres <input type="text" id="aiUrl" value="http://localhost:11434"></label><label>Model <input type="text" id="aiModel" placeholder="ollama list çıktısındaki ad"></label><button class="primary" id="aiRun">Değerlendirme yaz</button></div><div id="aiOut">${aiHtml()}</div></section>
      <section class="card"><h2>Rapor</h2>${reportBody()}</section>`
  };
  function aiHtml() {
    if (!ai) return '';
    const c = C.checkCitations(ai.text, ev);
    return `<p>${tag(C.S.GUESS)} ${e(ai.model)} tarafından yazıldı. Bulgu değildir; kaynaklarıyla karşılaştırın.</p><pre class="ai">${e(ai.text)}</pre>` +
      (c.unknown.length ? `<p>⚠ Var olmayan bulgu kodları: ${e(c.unknown.join(', '))}</p>` : '') + (c.uncited.length ? `<p>⚠ Kaynak göstermeyen ${c.uncited.length} ifade var.</p>` : '');
  }
  const reportBody = () => `<p class="muted">Kayıt aralığı: ${e(G.full(ev.since))} – ${e(G.full(ev.collectedAt))}. Saatler bu bilgisayarın saat dilimindedir.${ev.skipped ? ` Okunamayan ${ev.skipped} kayıt atlandı.` : ''}</p>
    <h3>Bulgular</h3>${findingsTable()}<h3>Ağ</h3><div class="chart">${G.networkChart(ev)}</div>${endpointTable()}<h3>Yaşam döngüsü</h3><div class="chart">${G.lifecycleChart(ev)}</div>${sessionTable()}
    <h3>Bileşen ilişkileri</h3><div class="chart">${G.graphChart(ev)}</div>${peTable()}<h3>Eksik kaynaklar</h3>${missingTable()}<h3>Kanıt dizini</h3>${evidenceTable()}`;

  function render() {
    $('tabs').innerHTML = TABS.map(([k, l]) => `<button role="tab" id="t-${k}" data-tab="${k}" aria-selected="${k === tab}" tabindex="${k === tab ? 0 : -1}">${l}</button>`).join('');
    $('view').setAttribute('aria-labelledby', 't-' + tab);
    $('view').innerHTML = VIEWS[tab](); $('banner').hidden = !ev.synthetic; $('tip').hidden = true;
  }
  function say(t) { $('msg').textContent = t; $('msg').hidden = !t; }
  function load(next, note) { ev = next; ai = null; say(note || (ev.skipped ? `${ev.skipped} geçersiz kayıt atlandı.` : '')); render(); }
  const readJson = async f => C.normalize(JSON.parse((await f.text()).replace(/^\uFEFF/, '')));

  function save(blob, name) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000); }
  async function png(svgs, name) {
    svgs = svgs.filter(Boolean); if (!svgs.length) return say('PNG için çizilecek kayıt yok.');
    const imgs = await Promise.all(svgs.map(s => new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = () => no(new Error('Grafik PNG biçimine çevrilemedi.')); i.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(s); })));
    const w = Math.max(...imgs.map(i => i.width)), ht = i => i.height * w / i.width, h = imgs.reduce((t, i) => t + ht(i), 0), c = document.createElement('canvas'), k = Math.min(2, 16000 / Math.max(w, h));
    c.width = w * k; c.height = h * k; const x = c.getContext('2d'); x.scale(k, k); x.fillStyle = '#191919'; x.fillRect(0, 0, w, h);
    let y = 0; for (const i of imgs) { x.drawImage(i, 0, y, w, ht(i)); y += ht(i); }
    c.toBlob(b => b ? save(b, name + '.png') : say('PNG oluşturulamadı.'), 'image/png');
  }
  const CH = { ag: () => G.networkChart(ev), 'yasam-dongusu': () => G.lifecycleChart(ev), 'bilesen-grafigi': () => G.graphChart(ev) };
  const prefix = () => (ev.synthetic ? 'atlas-rapor-DEMO' : 'atlas-rapor');

  async function runAi() {
    const url = $('aiUrl').value.trim().replace(/\/+$/, ''), model = $('aiModel').value.trim(), src = ev;
    if (!C.loopback(url)) return say('Yalnızca http://localhost veya http://127.0.0.1 adresi kullanılabilir.');
    if (!model) return say('Model adını yazın.');
    $('aiRun').disabled = true; say('Yerel model yazıyor…');
    try {
      const r = await fetch(url + '/api/generate', { method: 'POST', body: JSON.stringify({ model, prompt: C.buildPrompt(ev), stream: false, options: { temperature: 0.1 } }) });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const j = await r.json(); if (!j.response) throw new Error('boş yanıt');
      if (src !== ev) return;
      ai = { model, text: String(j.response).trim() }; say(''); if (tab === 'rapor') $('aiOut').innerHTML = aiHtml();
    } catch (x) { say('Yerel modele ulaşılamadı: ' + x.message + '. Ollama çalışıyor mu? Paneli http://localhost üzerinden açmayı deneyin.'); }
    finally { const b = $('aiRun'); if (b) b.disabled = false; }
  }

  document.addEventListener('change', async x => {
    const t = x.target; if (t.type !== 'file' || !t.files.length) return;
    const list = [...t.files];
    try {
      if (t.id === 'fJson') load(await readJson(list[0]));
      if (t.id === 'fOld') { other = await readJson(list[0]); say(''); render(); }
      if (t.id === 'fPe') {
        if (ev.synthetic) ev = C.emptyEvidence();
        const errs = [];
        for (const f of list) try {
          const b = await f.arrayBuffer(), p = C.parsePE(b, f.name);
          if (crypto.subtle) p.sha256 = [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map(v => v.toString(16).padStart(2, '0')).join('');
          ev.pe = ev.pe.filter(q => C.lc(q.name) !== C.lc(p.name)).concat(p);
        } catch (y) { errs.push(y.message); }
        load(ev, errs.join('\n'));
      }
    } catch (y) { say('Dosya açılamadı: ' + y.message); }
    t.value = '';
  });
  document.addEventListener('click', x => {
    const t = x.target.closest('button'); if (!t) return;
    if (t.dataset.tab) { tab = t.dataset.tab; render(); $('t-' + tab).focus(); }
    if (t.dataset.png) png([CH[t.dataset.png]()], prefix() + '-' + t.dataset.png).catch(y => say(y.message));
    if (t.id === 'bDemo') { other = C.normalize(AtlasDemo(0)); load(C.normalize(AtlasDemo(1))); }
    if (t.id === 'xJson') save(new Blob([JSON.stringify(ev, null, 2)], { type: 'application/json' }), ev.synthetic ? 'atlas-proje-DEMO.json' : 'atlas-proje.json');
    if (t.id === 'xPng') png(Object.values(CH).map(f => f()), prefix()).catch(y => say(y.message));
    if (t.id === 'xHtml') save(new Blob([`<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Atlas kanıt raporu</title><style>${document.querySelector('style').textContent}</style></head><body>${ev.synthetic ? '<div id="banner">SENTETİK DEMO VERİSİ: Gerçek bir uygulamadan toplanmadı.</div>' : ''}<main><h1>Atlas kanıt raporu</h1>${reportBody()}${ai ? '<h3>Yerel yapay zekâ değerlendirmesi</h3>' + aiHtml() : ''}</main></body></html>`], { type: 'text/html' }), prefix() + '.html');
    if (t.id === 'aiRun') runAi();
  });
  $('tabs').addEventListener('keydown', x => {
    const d = { ArrowRight: 1, ArrowLeft: -1 }[x.key]; if (!d) return;
    tab = TABS[(TABS.findIndex(t => t[0] === tab) + d + TABS.length) % TABS.length][0]; render(); $('t-' + tab).focus();
  });
  document.addEventListener('mousemove', x => {
    const t = x.target.closest && x.target.closest('[data-tip]'), p = $('tip'); if (!t) { p.hidden = true; return; }
    p.textContent = t.dataset.tip; p.hidden = false;
    p.style.left = Math.min(x.clientX + 14, innerWidth - p.offsetWidth - 8) + 'px'; p.style.top = Math.min(x.clientY + 14, innerHeight - p.offsetHeight - 8) + 'px';
  });
  render();
})();
