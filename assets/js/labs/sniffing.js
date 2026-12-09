/* L4 labs: pcap filter playground, sniff-then-spoof reply builder, endianness */
(function () {
  const { $, bind } = CIOT;

  // ---------- pcap filter subset ----------
  const PKTS = [
    { d: 'Telnet keystroke', proto: 'tcp', src: '10.0.2.6', dst: '10.0.2.7', sp: 51234, dp: 23 },
    { d: 'Telnet echo', proto: 'tcp', src: '10.0.2.7', dst: '10.0.2.6', sp: 23, dp: 51234 },
    { d: 'ping request', proto: 'icmp', src: '10.0.2.6', dst: '8.8.8.8' },
    { d: 'ping reply', proto: 'icmp', src: '8.8.8.8', dst: '10.0.2.6' },
    { d: 'DNS query', proto: 'udp', src: '10.0.2.6', dst: '10.0.2.3', sp: 40001, dp: 53 },
    { d: 'DNS reply', proto: 'udp', src: '10.0.2.3', dst: '10.0.2.6', sp: 53, dp: 40001 },
    { d: 'HTTP request', proto: 'tcp', src: '10.0.2.6', dst: '93.184.216.34', sp: 51800, dp: 80 },
    { d: 'HTTPS request', proto: 'tcp', src: '10.0.2.8', dst: '142.250.4.100', sp: 52011, dp: 443 },
    { d: 'SSH login', proto: 'tcp', src: '192.168.1.20', dst: '10.0.2.7', sp: 60022, dp: 22 },
    { d: 'ARP who-has', proto: 'arp', src: '10.0.2.6', dst: '10.0.2.1' },
    { d: 'NTP sync', proto: 'udp', src: '10.0.2.8', dst: '129.6.15.28', sp: 123, dp: 123 },
  ];
  const ipNum = ip => ip.split('.').reduce((a, o) => a * 256 + (+o), 0);
  function tokenize(s) { return s.replace(/\(/g, ' ( ').replace(/\)/g, ' ) ').trim().split(/\s+/).filter(Boolean); }
  function parse(tokens) {
    let i = 0;
    const peek = () => tokens[i], next = () => tokens[i++];
    function expr() { let l = term(); while (peek() === 'or' || peek() === '||') { next(); const r = term(); const a = l; l = p => a(p) || r(p); } return l; }
    function term() { let l = factor(); while (peek() === 'and' || peek() === '&&' || (peek() && !['or', '||', ')'].includes(peek()))) { if (peek() === 'and' || peek() === '&&') next(); const r = factor(); const a = l; l = p => a(p) && r(p); } return l; }
    function factor() {
      const t = next();
      if (t === undefined) throw new Error('unexpected end of filter');
      if (t === 'not' || t === '!') { const f = factor(); return p => !f(p); }
      if (t === '(') { const e = expr(); if (next() !== ')') throw new Error('missing )'); return e; }
      if (['tcp', 'udp', 'icmp', 'arp'].includes(t)) return p => p.proto === t;
      if (t === 'ip') return p => p.proto !== 'arp';
      let dir = null, tt = t;
      if (t === 'src' || t === 'dst') { dir = t; tt = next(); }
      if (tt === 'port') {
        const n = +next(); if (!Number.isFinite(n)) throw new Error('port needs a number');
        return p => p.sp !== undefined && (dir === 'src' ? p.sp === n : dir === 'dst' ? p.dp === n : p.sp === n || p.dp === n);
      }
      if (tt === 'host') {
        const ip = next(); if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip || '')) throw new Error('host needs an IPv4 address');
        return p => (dir === 'src' ? p.src === ip : dir === 'dst' ? p.dst === ip : p.src === ip || p.dst === ip);
      }
      if (tt === 'net') {
        const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(next() || ''); if (!m) throw new Error('net needs a.b.c.d/len');
        const len = +m[2], mask = len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0, base = (ipNum(m[1]) & mask) >>> 0;
        const inNet = ip => ((ipNum(ip) & mask) >>> 0) === base;
        return p => (dir === 'src' ? inNet(p.src) : dir === 'dst' ? inNet(p.dst) : inNet(p.src) || inNet(p.dst));
      }
      throw new Error(`unknown word “${tt}”`);
    }
    const f = expr(); if (i < tokens.length) throw new Error(`unexpected “${tokens[i]}”`); return f;
  }
  $('#f-pre').addEventListener('change', () => { if ($('#f-pre').value) { $('#f-expr').value = $('#f-pre').value; $('#f-expr').dispatchEvent(new Event('input')); } });
  bind($('#lab-filter'), () => {
    let f;
    try { f = parse(tokenize($('#f-expr').value)); }
    catch (e) { $('#f-out').innerHTML = `<div class="output bad-text">Filter error: ${e.message}</div>`; return; }
    let n = 0;
    const rows = PKTS.map(p => { const ok = f(p); if (ok) n++; return `<tr style="${ok ? 'background:var(--good-soft)' : 'opacity:.5'}"><td>${ok ? '✓ captured' : '— dropped in kernel'}</td><td>${p.d}</td><td>${p.proto.toUpperCase()}</td><td class="mono">${p.src}${p.sp !== undefined ? ':' + p.sp : ''}</td><td class="mono">${p.dst}${p.dp !== undefined ? ':' + p.dp : ''}</td></tr>`; });
    $('#f-out').innerHTML = `<table><tr><th>BPF verdict</th><th>Packet</th><th>Proto</th><th>Source</th><th>Destination</th></tr>${rows.join('')}</table><p class="small muted">${n} of ${PKTS.length} packets reach user space. Note that <code>and</code> binds tighter than <code>or</code>: compare the two HTTP/HTTPS presets.</p>`;
  });

  // ---------- sniff then spoof ----------
  bind($('#lab-spoof'), () => {
    const src = $('#s-src').value, dst = $('#s-dst').value, id = $('#s-id').value, seq = $('#s-seq').value;
    $('#s-out').innerHTML = `<b>Captured</b>: IP(src=${src}, dst=${dst}) / ICMP(type=8 echo-request, id=${id}, seq=${seq}) / data<br>
      <b>Forged reply</b>: IP(src=<b>${dst}</b>, dst=<b>${src}</b>) / ICMP(type=<b>0</b> echo-reply, id=<b>${id}</b>, seq=<b>${seq}</b>) / same data<br>
      <span class="small">Source and destination are swapped, so the reply appears to come from ${dst}. The id and seq must match or the ping program ignores it. The victim sees "reply from ${dst}" even though ${dst} never answered: the raw socket with <code>IP_HDRINCL</code> lets the attacker write any source address.</span>`;
  });

  // ---------- endianness ----------
  bind($('#lab-endian'), () => {
    const v = $('#n-val').value.replace(/^0x/i, '').replace(/[^0-9a-f]/gi, '').toUpperCase().padStart(8, '0').slice(-8);
    const a = parseInt($('#n-addr').value.replace(/^0x/i, ''), 16) || 0;
    const b = [0, 2, 4, 6].map(i => v.slice(i, i + 2));
    const row = (arr, label) => `<tr><td>${label}</td>${arr.map(x => `<td class="mono">${x}</td>`).join('')}</tr>`;
    const addr = [0, 1, 2, 3].map(i => '0x' + (a + i).toString(16).toUpperCase());
    $('#n-out').innerHTML = `<div class="table-wrap"><table><tr><th>Address</th>${addr.map(x => `<th class="mono">${x}</th>`).join('')}</tr>${row(b, 'Big endian (network order)')}${row(b.slice().reverse(), 'Little endian (x86)')}</table></div>
      <span class="small">On a little-endian host, <code>htonl(0x${v})</code> swaps the bytes so they go on the wire as ${b.join(' ')} (most significant first).</span>`;
  });
})();
