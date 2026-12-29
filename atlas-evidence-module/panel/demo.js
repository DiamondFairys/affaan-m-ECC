/* Uydurma veri: yalnızca arayüzü denemek içindir. IP adresleri belgeleme aralığındandır (RFC 5737). */
(function (root, f) { if (typeof module === 'object' && module.exports) module.exports = f; else root.AtlasDemo = f; })(typeof self !== 'undefined' ? self : this, function (variant) {
  const t0 = Date.parse('2026-01-05T09:00:00Z') + (variant ? 864e5 : 0), at = s => new Date(t0 + s * 1000).toISOString();
  const events = [], network = [], A = 'Demo Launcher.exe', M = 'demo-main.exe', D = 'DemoModule.dll';
  const n = variant ? 4 : 3;
  for (let i = 0; i < n; i++) {
    const s = i * 1500, len = [700, 1100, 420, 900][i], src = 'Sysmon', crash = i === 2;
    events.push({ time: at(s), kind: 'start', process: A, pid: 100 + i, parent: 'explorer.exe', parentPid: 50, source: src + '/1', recordId: 'd' + i },
      { time: at(s + 4), kind: 'start', process: M, pid: 200 + i, parent: A, parentPid: 100 + i, source: src + '/1', recordId: 'm' + i },
      { time: at(s + 6), kind: 'load', process: M, pid: 200 + i, module: D, inTarget: true, source: src + '/7', recordId: 'l' + i },
      { time: at(s + len), kind: crash ? 'crash' : 'stop', process: M, pid: 200 + i, source: crash ? 'Application/1000' : src + '/5', recordId: 'c' + i, detail: crash ? 'Hatalı modül: ' + D : '' },
      { time: at(s + len + 5), kind: 'stop', process: A, pid: 100 + i, source: src + '/5', recordId: 's' + i });
    for (let k = 0; k < len / 60; k++) network.push({ firstSeen: at(s + 8 + k * 60), lastSeen: at(s + 12 + k * 60), process: M, pid: 200 + i, remote: k % 4 ? '203.0.113.10' : '198.51.100.7', port: 443, hostHint: k % 4 ? 'api.example.com' : '', source: src + '/3', recordId: 'n' + i + '-' + k });
  }
  if (variant) network.push({ firstSeen: at(5000), process: A, pid: 103, remote: '192.0.2.44', port: 80, source: 'Sysmon/3', recordId: 'x' });
  const imp = [['KERNEL32.dll', ['CreateProcessW']], ['USER32.dll', ['MessageBoxW']]];
  const pe = (name, extra, isDll) => ({ name, size: 100000, sha256: (variant && isDll ? 'b' : 'a').repeat(64), machine: 'x64', isDll: !!isDll, subsystem: 'Windows GUI', sections: [{ name: '.text', size: 50000, entropy: 6.2 }], imports: imp.concat(extra).map(([dll, functions]) => ({ dll, functions })), exports: isDll ? ['DemoInit'] : [] });
  return { schema: 'atlas-evidence/1', synthetic: true, collectedAt: at(7200), since: at(0), sampleMinutes: 0, targets: [A, M, D],
    sources: [{ name: 'Sysmon (1/3/5/7)', status: 'ok', count: 60 }, { name: 'Security günlüğü (4688/4689)', status: 'denied', detail: 'Yönetici olarak çalıştırın.' }],
    pe: [pe(A, []), pe(M, [['WINHTTP.dll', ['WinHttpOpen']], ['bcrypt.dll', ['BCryptOpenAlgorithmProvider']]]), pe(D, [['WS2_32.dll', ['#23']]], true)], events, network };
});
