/* SVG üreticileri. Renkler doğrudan yazılır; böylece PNG ve HTML dışa aktarmada aynı görünür. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory(require('./core.js'));
  else root.AtlasCharts = factory(root.AtlasCore);
})(typeof self !== 'undefined' ? self : this, function (C) {
  'use strict';
  const INK = '#efefef', SUB = '#9c9c9c', GRID = '#303030', AXIS = '#474747', BG = '#191919', BLUE = '#338ced', CRIT = '#dc3c3d', WARN = '#fbb315';
  const e = C.esc, cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
  const time = (ms, span) => new Date(ms).toLocaleString('tr-TR', span > 36e5 * 20 ? { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' } : { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const full = v => (v ? new Date(v).toLocaleString('tr-TR') : 'bilinmiyor');
  const txt = (x, y, s, o = {}) => `<text x="${x}" y="${y}" fill="${o.fill || INK}" font-size="${o.size || 12}" text-anchor="${o.anchor || 'start'}"${o.weight ? ` font-weight="${o.weight}"` : ''}>${e(s)}</text>`;
  const svg = (w, h, title, body, syn) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="${e(title)}" font-family="system-ui, 'Segoe UI', sans-serif"><rect width="${w}" height="${h}" fill="${BG}"/>${txt(20, 28, title, { size: 15, weight: 600 })}${syn ? txt(w - 20, 28, 'SENTETİK DEMO VERİSİ', { anchor: 'end', fill: WARN, weight: 600 }) : ''}${body}</svg>`;
  const bar = (x, y, w, h) => { const r = Math.min(4, w / 2, h); return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`; };

  function networkChart(ev) {
    const b = C.buckets(ev); if (!b.length) return '';
    const W = 960, H = 280, L = 48, R = 20, T = 48, B = 40, max = Math.max(...b.map(x => x.count)), step = Math.max(1, Math.ceil(max / 4)), top = step * Math.ceil(max / step);
    const y = v => H - B - v / top * (H - B - T), bw = (W - L - R) / b.length, span = b[b.length - 1].to - b[0].from;
    let s = '';
    for (let v = 0; v <= top; v += step) s += `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="${v ? GRID : AXIS}"/>` + txt(L - 8, y(v) + 4, String(v), { anchor: 'end', fill: SUB });
    b.forEach((x, i) => {
      const tip = `${time(x.from, span)} – ${time(x.to, span)}: ${x.count} bağlantı`;
      if (x.count) s += `<path d="${bar(L + i * bw + 1, y(x.count), bw - 2, H - B - y(x.count))}" fill="${BLUE}"/>`;
      s += `<rect data-tip="${e(tip)}" x="${L + i * bw}" y="${T}" width="${bw}" height="${H - B - T}" fill="transparent"/>`;
    });
    [0, 6, 12, 18].forEach(i => { s += txt(L + i * bw, H - B + 20, time(b[i].from, span), { fill: SUB }); });
    s += txt(W - R, H - B + 20, time(b[b.length - 1].to, span), { fill: SUB, anchor: 'end' });
    return svg(W, H, 'Zaman aralığı başına yeni bağlantı sayısı', s, ev.synthetic);
  }

  function lifecycleChart(ev) {
    const ss = C.buildSessions(ev); if (!ss.length) return '';
    const names = [...new Set(ss.map(s => s.process))], W = 960, L = 190, R = 28, T = 56, row = 44, H = T + names.length * row + 66;
    const ts = ss.flatMap(s => [s.start, s.stop]).filter(Boolean).map(Date.parse), a = Math.min(...ts), z = Math.max(...ts, a + 1000), span = z - a;
    const x = t => L + (t - a) / span * (W - L - R);
    let s = '';
    for (let i = 0; i <= 4; i++) { const t = a + span * i / 4; s += `<line x1="${x(t)}" x2="${x(t)}" y1="${T - 8}" y2="${H - 58}" stroke="${GRID}"/>` + txt(x(t), H - 40, time(t, span), { fill: SUB, anchor: i === 0 ? 'start' : i === 4 ? 'end' : 'middle' }); }
    names.forEach((n, i) => { s += txt(L - 12, T + i * row + 22, cut(n, 24), { anchor: 'end' }); });
    ss.forEach(q => {
      const y = T + names.indexOf(q.process) * row + 8, known = q.start && q.stop, x0 = x(Date.parse(q.start || q.stop)), w = known ? Math.max(4, x(Date.parse(q.stop)) - x0) : 6;
      const state = q.end === 'crash' ? 'çökme' : q.end === 'stop' ? 'kapandı' : 'bitiş kaydı yok';
      const tip = `${q.process} (PID ${q.pid})\nBaşlangıç: ${full(q.start)}\nBitiş: ${full(q.stop)}\nSonuç: ${state}`;
      s += known ? `<rect x="${x0}" y="${y}" width="${w}" height="20" rx="4" fill="${BLUE}" stroke="${BG}" stroke-width="1"/>` : `<rect x="${x0 - (q.start ? 0 : 6)}" y="${y + 1}" width="6" height="18" rx="2" fill="${BG}" stroke="${BLUE}" stroke-width="2"/>`;
      if (q.end === 'crash') { const c = x(Date.parse(q.stop)); s += `<path d="M${c - 5},${y + 5}l10,10m0,-10l-10,10" stroke="${BG}" stroke-width="6"/><path d="M${c - 5},${y + 5}l10,10m0,-10l-10,10" stroke="${CRIT}" stroke-width="3"/>`; }
      s += `<rect data-tip="${e(tip)}" x="${x0 - 8}" y="${y - 6}" width="${w + 16}" height="32" fill="transparent"/>`;
    });
    const ly = H - 14;
    s += `<rect x="${L}" y="${ly - 10}" width="22" height="11" rx="3" fill="${BLUE}"/>` + txt(L + 30, ly, 'Başlangıç ve bitiş kayıtlı', { fill: SUB })
      + `<rect x="${L + 210}" y="${ly - 10}" width="6" height="11" rx="2" fill="${BG}" stroke="${BLUE}" stroke-width="2"/>` + txt(L + 224, ly, 'Tek ucu kayıtlı', { fill: SUB })
      + `<path d="M${L + 350},${ly - 9}l9,9m0,-9l-9,9" stroke="${CRIT}" stroke-width="3"/>` + txt(L + 368, ly, 'Çökme', { fill: SUB });
    return svg(W, H, 'Süreç oturumları', s, ev.synthetic);
  }

  const TYPE = { spawn: 'başlatır', load: 'yükler', import: 'içe aktarır', net: 'bağlanır' };
  const KIND = { exe: 'hedef uygulama', process: 'ilişkili süreç', dll: 'hedef kütüphane', module: 'yüklenen modül', group: 'bağımlılık sınıfı', net: 'ağ' };
  function graphChart(ev) {
    const g = C.buildGraph(ev); if (!g.nodes.length) return '';
    const cols = Math.max(...g.nodes.map(n => n.col)) + 1, W = Math.max(960, cols * 250), nw = 178, nh = 48, gap = 26, T = 60;
    // Son sütun dışındaki her düğüm kendi satırındadır; çizgiler o satırdan boş ilerler, kutuların arkasından geçmez.
    const last = g.nodes.filter(n => cols > 1 && n.col === cols - 1), lanes = g.nodes.filter(n => !last.includes(n)).sort((a, b) => a.col - b.col);
    const rows = Math.max(lanes.length, last.length), H = T + rows * (nh + gap) + 48, pos = {};
    const place = (n, k) => { pos[n.id] = { x: cols === 1 ? 24 : 24 + n.col * (W - 48 - nw) / (cols - 1), y: T + k * (nh + gap) }; };
    lanes.forEach(place); last.forEach((n, k) => place(n, k + (rows - last.length) / 2));
    let s = `<defs><marker id="ok" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0L8,4L0,8Z" fill="${SUB}"/></marker></defs>`;
    g.edges.forEach(q => {
      const a = pos[q.from], b = pos[q.to]; let d;
      const shift = q.observed ? -7 : 7, y1 = a.y + nh / 2 + shift, y2 = b.y + nh / 2 + shift;
      if (q.from === q.to) d = `M${a.x + nw - 30},${a.y}c0,-22 24,-22 24,0`;
      else if (b.x > a.x) { const x1 = a.x + nw, x2 = b.x - 2, h = Math.max(x1, x2 - 66), m = (h + x2) / 2; d = `M${x1},${y1}H${h}C${m},${y1} ${m},${y2} ${x2},${y2}`; }
      else if (b.x === a.x) d = `M${a.x + nw},${y1}C${a.x + nw + 40},${y1} ${a.x + nw + 40},${y2} ${b.x + nw + 2},${y2}`;
      else d = `M${a.x},${y1}C${a.x - 40},${y1 + 40} ${b.x + nw + 40},${y2 + 40} ${b.x + nw + 2},${y2}`;
      const name = id => g.nodes.find(n => n.id === id).label;
      const tip = `${name(q.from)} → ${name(q.to)}: ${TYPE[q.type]}\n${q.observed ? 'Çalışırken gözlendi' : 'Statik bağımlılık; çağrıldığı gözlenmedi'}\nKanıt: ${q.refs.slice(0, 6).join(', ')}${q.refs.length > 6 ? ' …' : ''}`;
      s += `<path d="${d}" fill="none" stroke="${q.observed ? BLUE : SUB}" stroke-width="${q.observed ? 2 : 1.5}"${q.observed ? '' : ' stroke-dasharray="5 4"'} marker-end="url(#ok)"/><path data-tip="${e(tip)}" d="${d}" fill="none" stroke="transparent" stroke-width="14"/>`;
    });
    g.nodes.forEach(n => {
      const p = pos[n.id], hot = n.kind === 'exe' || n.kind === 'dll', sub = n.detail.length ? n.detail.length + (n.kind === 'net' ? ' uç nokta' : ' DLL') : KIND[n.kind];
      s += `<g data-tip="${e(n.label + '\n' + KIND[n.kind] + (n.detail.length ? '\n' + n.detail.slice(0, 14).join('\n') + (n.detail.length > 14 ? '\n…' : '') : ''))}"><rect x="${p.x}" y="${p.y}" width="${nw}" height="${nh}" rx="8" fill="#242424" stroke="${hot ? INK : AXIS}" stroke-width="${hot ? 1.5 : 1}"/>${txt(p.x + 12, p.y + 21, cut(n.label, 23), { weight: hot ? 600 : 400 })}${txt(p.x + 12, p.y + 38, sub, { fill: SUB, size: 11 })}</g>`;
    });
    const y = H - 16;
    s += `<line x1="24" x2="54" y1="${y - 4}" y2="${y - 4}" stroke="${BLUE}" stroke-width="2"/>` + txt(62, y, 'Çalışırken gözlendi', { fill: SUB }) + `<line x1="210" x2="240" y1="${y - 4}" y2="${y - 4}" stroke="${SUB}" stroke-width="1.5" stroke-dasharray="5 4"/>` + txt(248, y, 'Yalnızca statik bağımlılık', { fill: SUB });
    return svg(W, H, 'Bileşen ve bağımlılık ilişkileri', s, ev.synthetic);
  }
  return { networkChart, lifecycleChart, graphChart, full };
});
