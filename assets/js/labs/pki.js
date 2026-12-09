/* L11–L12 labs: chain check, Merkle inclusion proof, TLS attack match, SSL strip */
(function () {
  const { $, h, s, bind, num, cssVar, matchGame } = CIOT;

  // ---------- chain ----------
  bind($('#lab-chain'), () => {
    const root = $('#ch-root').value, int = $('#ch-int').value, name = $('#ch-name').value.trim().toLowerCase(), site = $('#ch-site').value.trim().toLowerCase();
    const st = $('#ch-st').value, who = $('#ch-who').value;
    const wild = name.startsWith('*.') && site.endsWith(name.slice(1)) && site.split('.').length === name.split('.').length;
    let msg;
    if (root === 'no') msg = '<span class="bad-text">Rejected</span>: the chain does not end at a root in the trust store (a self-signed or unknown CA). The user sees a warning.';
    else if (int === 'bad') msg = '<span class="bad-text">Rejected</span>: the intermediate\'s signature does not verify with the root\'s public key.';
    else if (name !== site && !wild) msg = `<span class="bad-text">Rejected</span>: the certificate is for ${name}, not ${site} (this is what stops a poisoned DNS answer from working).`;
    else if (st === 'exp') msg = '<span class="bad-text">Rejected</span>: outside its validity window.';
    else if (st === 'rev') msg = '<span class="bad-text">Rejected, if the browser checks</span>: the serial is on the CRL / OCSP says revoked. Many clients skip or soft-fail these checks.';
    else if (who === 'rogue') msg = '<span class="bad-text">Accepted!</span> Any trusted CA may sign any name, so a mis-issued or compelled certificate passes every check. Only Certificate Transparency, Perspectives-style notaries or pinning would notice.';
    else msg = '<span class="good-text">Accepted</span>: every signature verifies up to a trusted root, the name matches and the certificate is current.';
    $('#ch-out').innerHTML = msg;
  });

  // ---------- Merkle ----------
  const H = str => { let x = 0x2545; for (let i = 0; i < str.length; i++) { x = (Math.imul(x ^ str.charCodeAt(i), 0x9E37) + 0x79B9) & 0xFFFF; x ^= x >>> 7; } return x.toString(16).toUpperCase().padStart(4, '0'); };
  function drawMerkle() {
    const n = Math.min(16, Math.max(2, num('#mk-n') | 0)), idx = Math.min(n - 1, Math.max(0, num('#mk-i') | 0)), tamper = $('#mk-tamper').checked;
    const leavesOld = Array.from({ length: n }, (_, i) => H('cert-' + i));
    const levels = [leavesOld];
    while (levels[levels.length - 1].length > 1) {
      const prev = levels[levels.length - 1], next = [];
      for (let i = 0; i < prev.length; i += 2) next.push(i + 1 < prev.length ? H(prev[i] + prev[i + 1]) : prev[i]);
      levels.push(next);
    }
    // proof
    const proof = []; let k = idx;
    for (let l = 0; l < levels.length - 1; l++) { const sib = k ^ 1; if (sib < levels[l].length) proof.push({ l, k: sib, h: levels[l][sib], left: sib < k }); k >>= 1; }
    const leaf = tamper ? H('cert-' + idx + '-forged') : leavesOld[idx];
    let acc = leaf;
    for (const p of proof) acc = p.left ? H(p.h + acc) : H(acc + p.h);
    const root = levels[levels.length - 1][0];
    // draw
    const W = Math.max(520, n * 60), LH = 52, Hh = levels.length * LH + 10;
    const svg = s('svg', { viewBox: `0 0 ${W} ${Hh}`, width: W, height: Hh });
    const fg = cssVar('--text'), acc1 = cssVar('--accent'), good = cssVar('--good'), muted = cssVar('--muted');
    const X = (l, i) => { const leafW = W / n; const lo = i * Math.pow(2, l), hi = Math.min(n, (i + 1) * Math.pow(2, l)) - 1; return ((lo + hi) / 2 + 0.5) * leafW; };
    const pathSet = new Set(); { let kk = idx; for (let l = 0; l < levels.length; l++) { pathSet.add(l + ':' + kk); kk >>= 1; } }
    const proofSet = new Set(proof.map(p => p.l + ':' + p.k));
    levels.forEach((lv, l) => lv.forEach((hh, i) => {
      const x = X(l, i), y = Hh - 20 - l * LH;
      if (l > 0) { const c1 = 2 * i, c2 = 2 * i + 1; [c1, c2].forEach(c => { if (c < levels[l - 1].length) svg.append(s('line', { x1: x, y1: y + 8, x2: X(l - 1, c), y2: y + LH - 12, stroke: muted, 'stroke-width': 1 })); }); }
      const key = l + ':' + i, onPath = pathSet.has(key), inProof = proofSet.has(key);
      svg.append(s('rect', { x: x - 24, y: y - 10, width: 48, height: 20, rx: 4, fill: inProof ? cssVar('--good-soft') : onPath ? cssVar('--accent-soft') : cssVar('--surface'), stroke: inProof ? good : onPath ? acc1 : muted }));
      svg.append(s('text', { x, y: y + 4, 'text-anchor': 'middle', 'font-size': 10, 'font-family': 'monospace', fill: fg }, l === 0 && i === idx && tamper ? H('cert-' + idx + '-forged') : hh));
      if (l === 0) svg.append(s('text', { x, y: y + 22, 'text-anchor': 'middle', 'font-size': 9, fill: muted }, '#' + i));
    }));
    const box = $('#mk-tree'); box.innerHTML = ''; const wr = h('div', { class: 'chart' }); wr.append(svg); box.append(wr);
    CIOT.remember(box, drawMerkle);
    $('#mk-out').innerHTML = `Proof for leaf #${idx}: ${proof.map(p => `<code>${p.h}</code>`).join(', ')} (<b>${proof.length}</b> hashes ≈ log2 ${n}; green boxes). Recomputed root <code>${acc}</code> vs signed tree head root <code>${root}</code>: ` +
      (acc === root ? '<span class="good-text">match, the certificate is in the log</span>.' : '<span class="bad-text">mismatch</span>: the log can\'t change a leaf without changing the root everyone has already seen (and gossiped).');
  }
  bind($('#lab-merkle'), drawMerkle);

  // ---------- TLS match ----------
  matchGame($('#tm-game'), {
    buckets: [{ id: 'down', label: 'Downgrade of negotiated parameters' }, { id: 'pad', label: 'Padding oracle (MAC-then-encrypt)' }, { id: 'comp', label: 'Compression side channel' }, { id: 'rsa', label: 'RSA key-transport oracle' }, { id: 'reneg', label: 'Renegotiation' }, { id: 'fall', label: 'Version fallback' }, { id: 'cross', label: 'Cross-protocol' }],
    items: [
      { text: 'FREAK', bucket: 'down', why: 'Forces RSA_EXPORT (512-bit) through an implementation bug.' },
      { text: 'Logjam', bucket: 'down', why: 'Forces DHE_EXPORT, a protocol-level downgrade.' },
      { text: 'Lucky 13', bucket: 'pad', why: 'Timing of MAC checks on CBC padding (~256 tries per byte).' },
      { text: 'BEAST', bucket: 'pad', why: 'CBC weaknesses in old TLS; fixed by removing CBC in 1.3.' },
      { text: 'CRIME', bucket: 'comp', why: 'TLS compression: the compressed length leaks secrets.' },
      { text: 'BREACH', bucket: 'comp', why: 'HTTP-level compression; TLS 1.3 can\'t fix it.' },
      { text: 'Bleichenbacher', bucket: 'rsa', why: 'PKCS#1 v1.5 padding oracle on RSA key transport (1998).' },
      { text: 'DROWN', bucket: 'rsa', why: 'RSA key-transport oracle via SSLv2 (2016).' },
      { text: 'ROBOT', bucket: 'rsa', why: 'Bleichenbacher returns (2017).' },
      { text: 'Pizza attack', bucket: 'reneg', why: 'Splices the victim into the attacker\'s session.' },
      { text: 'Triple Handshake', bucket: 'reneg', why: 'Renegotiation / resumption flaw.' },
      { text: 'POODLE', bucket: 'fall', why: 'Browser falls back to SSL 3.0; fix: TLS_FALLBACK_SCSV.' },
      { text: 'ALPACA', bucket: 'cross', why: 'Certificate valid for the name, so a different service sharing it is accepted.' },
    ],
  });

  // ---------- SSL strip ----------
  bind($('#lab-strip'), () => {
    const typed = $('#st-type').value, hsts = $('#st-hsts').value === 'yes', prev = $('#st-prev').value === 'yes', pre = $('#st-pre').value === 'yes';
    let msg;
    if (pre) msg = '<span class="good-text">Safe</span>: the domain is on the built-in preload list, so the browser never makes a plain HTTP request, even on the first visit.';
    else if (hsts && prev) msg = '<span class="good-text">Safe</span>: the browser remembers the HSTS header from an earlier visit and upgrades to HTTPS itself; a bad certificate is a hard failure.';
    else if (typed === 'https') msg = '<span class="good-text">Safe for this request</span>: the user started with HTTPS. (But any http:// link on another page could still be stripped.)';
    else msg = `<span class="bad-text">Strippable</span>: the first request is plain HTTP. The attacker answers it, rewrites every https:// link, redirect and form to http://, and talks HTTPS to the bank himself. ${hsts ? 'The HSTS header is never seen because the attacker removes it. Only preloading helps on a first visit.' : 'The site should send HSTS (and get preloaded).'}`;
    $('#st-out').innerHTML = msg;
  });
})();
