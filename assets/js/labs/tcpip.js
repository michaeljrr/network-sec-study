/* L5–L6 labs: IP calculator, amplification, SYN flood queue, SYN cookie, RST/injection window, Qian binary search */
(function () {
  const { $, bind, num, fmt, plot } = CIOT;
  const ipNum = ip => ip.split('.').reduce((a, o) => a * 256 + (+o), 0);
  const ipStr = n => [24, 16, 8, 0].map(s => (n >>> s) & 255).join('.');

  // ---------- IP calculator ----------
  bind($('#lab-ip'), () => {
    const ip = $('#i-ip').value.trim();
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || ip.split('.').some(o => +o > 255)) { $('#i-out').innerHTML = '<span class="bad-text">Enter a dotted IPv4 address.</span>'; return; }
    const o1 = +ip.split('.')[0];
    const cls = o1 < 128 ? 'A' : o1 < 192 ? 'B' : o1 < 224 ? 'C' : o1 < 240 ? 'D (multicast)' : 'E (reserved)';
    const classLen = { A: 8, B: 16, C: 24 }[cls[0]];
    const lenTxt = $('#i-len').value.trim();
    const len = lenTxt === '' ? classLen : +lenTxt;
    const n = ipNum(ip);
    const priv = (n >>> 24) === 10 || (n >>> 20) === (172 * 16 + 1) || (n >>> 16) === (192 * 256 + 168);
    let out = `Class <b>${cls}</b>${classLen ? ` → classful split ${classLen} network bits / ${32 - classLen} host bits` : ''}. ${o1 === 127 ? '<b>Loopback.</b> ' : ''}${priv ? '<b>Private</b> address (not routed on the Internet; needs NAT).' : 'Public address.'}`;
    if (Number.isFinite(len) && len >= 0 && len <= 32 && cls[0] <= 'C') {
      const mask = len === 0 ? 0 : (0xFFFFFFFF << (32 - len)) >>> 0;
      const net = (n & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
      out += `<br>With /${len}: mask ${ipStr(mask)}, network <b>${ipStr(net)}</b>, broadcast <b>${ipStr(bc)}</b>, ${len >= 31 ? 2 ** (32 - len) : fmt(2 ** (32 - len) - 2, 0)} usable host addresses.`;
      out += `<br><span class="small muted">A Smurf attacker would send the spoofed echo request to ${ipStr(bc)}.</span>`;
    }
    $('#i-out').innerHTML = out;
  });

  // ---------- amplification ----------
  bind($('#lab-amp'), () => {
    const t = $('#am-type').value, up = num('#am-up');
    $('#am-hosts-l').style.display = t === 'smurf' ? '' : 'none';
    $('#am-fac-l').style.display = t === 'smurf' ? 'none' : '';
    if (t === 'smurf' && $('#am-fac').dataset.t !== 'smurf') { $('#am-fac').dataset.t = 'smurf'; }
    if (t !== 'smurf' && $('#am-fac').dataset.t !== t) { $('#am-fac').value = t === 'dns' ? 50 : 500; $('#am-fac').dataset.t = t; }
    const factor = t === 'smurf' ? num('#am-hosts') : num('#am-fac');
    const out = up * factor;
    $('#am-out').innerHTML = `Victim receives about <b>${out >= 1000 ? fmt(out / 1000, 3) + ' Gbit/s' : fmt(out, 3) + ' Mbit/s'}</b> (${fmt(factor, 0)}× the attacker's ${fmt(up, 3)} Mbit/s).<br>` +
      (t === 'smurf' ? 'Each spoofed echo request to the broadcast address makes every host reply to the victim. Fix: routers must not forward directed broadcasts; hosts ignore broadcast pings.'
        : `Small spoofed ${t === 'dns' ? 'DNS (e.g. ANY) queries to open resolvers' : 'NTP monlist requests'} come back as large replies, all addressed to the spoofed source = the victim. The victim never sees the attacker's IP.`);
  });

  // ---------- SYN flood queue ----------
  function drawSyn() {
    const Q = Math.max(1, num('#y-q') | 0), rate = Math.max(0, num('#y-rate')), to = Math.max(1, num('#y-to')), cookie = $('#y-cookie').checked;
    const legitRate = 5; // legit SYN/s
    const ts = [], occ = [], ok = [];
    let queue = []; // expiry times
    for (let t = 0; t <= 60; t += 0.5) {
      queue = queue.filter(e => e > t);
      let acc = 0, tot = 0;
      if (t >= 10) { // attack starts at 10 s
        const n = rate * 0.5;
        if (!cookie) for (let i = 0; i < n && queue.length < Q; i++) queue.push(t + to);
      }
      const ln = legitRate * 0.5;
      for (let i = 0; i < ln; i++) { tot++; if (cookie || queue.length < Q) acc++; }
      ts.push(t); occ.push(cookie ? 0 : queue.length); ok.push(100 * acc / tot);
    }
    plot($('#y-plot'), { height: 240, xlabel: 'time (s) — attack starts at 10 s', ylabel: 'value', ylim: [0, Math.max(Q, 100) * 1.05],
      series: [{ x: ts, y: occ, label: 'half-open TCBs in queue', mode: 'step' }, { x: ts, y: ok, label: 'legit SYNs accepted (%)', mode: 'step' }],
      hlines: [{ y: Q, label: 'queue size' }] });
    $('#y-out').innerHTML = cookie
      ? '<b>SYN cookies on:</b> the server stores nothing per SYN, so the queue never fills and every legitimate client gets in. The cost is a hash per SYN and a few TCP options lost (only 8 MSS values).'
      : rate * to >= Q
        ? `<b>Queue full after ${fmt(Q / rate, 3)} s</b>: ${fmt(rate, 0)} SYN/s × ${fmt(to, 0)} s timeout = ${fmt(rate * to, 0)} entries needed vs ${Q} slots. New legitimate SYNs are dropped while the CPU stays idle.`
        : `The attacker refills only ${fmt(rate * to, 0)} of ${Q} slots before entries time out, so some legitimate SYNs still get through. A faster attack (or longer timeout) fills the queue.`;
  }
  bind($('#lab-syn'), drawSyn);

  // ---------- SYN cookie ----------
  function mac24(s) { // toy keyed hash → 24 bits
    let h = 0x811C9DC5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    h ^= h >>> 16; h = Math.imul(h, 0x85EBCA6B) >>> 0; h ^= h >>> 13;
    return h & 0xFFFFFF;
  }
  bind($('#lab-cookie'), () => {
    const t = Math.min(31, Math.max(0, num('#c-t') | 0)), m = Math.min(7, Math.max(0, num('#c-mss') | 0));
    const tag = mac24([$('#c-key').value, $('#c-srv').value, $('#c-cli').value, t].join('|'));
    const isn = ((t << 27) | (m << 24) | tag) >>> 0;
    const hx = v => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');
    const bin = (v, b) => v.toString(2).padStart(b, '0');
    let out = `Cookie = <span class="mono">${bin(t, 5)} | ${bin(m, 3)} | ${bin(tag, 24)}</span> = <b>${hx(isn)}</b> (${isn})<br>
      <span class="small">5-bit time slot ${t} · 3-bit MSS index ${m} · 24-bit MAC(secret; IPs, ports, time) = 0x${tag.toString(16).toUpperCase().padStart(6, '0')}. Sent as the server's ISN in the SYN+ACK. Nothing is stored.</span><br>`;
    const ackTxt = $('#c-ack').value.trim();
    const expect = (isn + 1) >>> 0;
    if (!ackTxt) out += `A real client answers with ack = cookie + 1 = <b>${hx(expect)}</b>. Paste that (or any other value) into “ACK number” to test the server's check.`;
    else {
      const ack = parseInt(ackTxt.replace(/^0x/i, ''), 16) >>> 0;
      const c = (ack - 1) >>> 0, tt = c >>> 27, mm = (c >>> 24) & 7, tg = c & 0xFFFFFF;
      const good = tg === mac24([$('#c-key').value, $('#c-srv').value, $('#c-cli').value, tt].join('|'));
      out += good ? `<span class="good-text">Valid:</span> ack − 1 decodes to time ${tt}, MSS index ${mm}, and the recomputed MAC matches. The server now creates the connection.`
        : '<span class="bad-text">Invalid:</span> the recomputed 24-bit MAC does not match, so the ACK is dropped. A spoofer who never saw the SYN+ACK has a 1 in 2^24 chance per guess.';
    }
    $('#c-out').innerHTML = out;
  });

  // ---------- window check ----------
  bind($('#lab-win'), () => {
    const nx = num('#w-next'), w = num('#w-win'), sq = num('#w-seq'), f = $('#w-flag').value;
    const inWin = sq >= nx && sq < nx + w;
    let msg;
    if (f === 'R') msg = inWin ? `<span class="bad-text">Connection reset.</span> ${sq} is inside the window [${nx}, ${nx + w}). (Modern stacks want the exact next seq ${nx} and send a “challenge ACK” otherwise <span class="badge-extra">Extra</span>.)` : `<span class="good-text">Ignored.</span> ${sq} is outside the window [${nx}, ${nx + w}).`;
    else if (sq === nx) msg = '<span class="bad-text">Injected.</span> The data is exactly the next expected byte, so it is delivered to the application (e.g. a reverse-shell command). The real client\'s later bytes now look like duplicates, which is why hijacked sessions often freeze.';
    else if (inWin) msg = `Buffered at offset ${sq - nx} with a gap before it: <b>no effect yet</b>. It is delivered only after the ${sq - nx} missing bytes arrive (and the real client's data would overwrite that range).`;
    else msg = '<span class="good-text">Dropped:</span> outside the receive window.';
    $('#w-out').innerHTML = msg;
  });

  // ---------- Qian binary search ----------
  function runQian() {
    const Y = Math.min(4294967295, Math.max(0, Math.floor(num('#q-y'))));
    let lo = 0, hi = 4294967295, k = 0; const lines = [];
    while (lo < hi) {                       // invariant: lo ≤ Y ≤ hi
      const mid = Math.floor((lo + hi + 1) / 2), probe = mid - 1;
      const below = probe < Y;              // counter increments iff probe < Y
      k++;
      lines.push(`probe ${String(k).padStart(2, ' ')}: seq ${String(probe).padStart(10, ' ')} → DelayedACKLost ${below ? '+1 (seq < Y)' : 'unchanged (seq ≥ Y)'}`);
      if (below) lo = mid; else hi = mid - 1;
    }
    lines.push(`<b>Y = ${lo}</b> found after <b>${k}</b> probes (log2 2^32 = 32). The malware only reported one bit per probe.`);
    $('#q-out').innerHTML = lines.join('<br>');
  }
  $('#q-rand').addEventListener('click', () => { $('#q-y').value = Math.floor(Math.random() * 4294967296); runQian(); });
  bind($('#lab-qian'), runQian);
})();
