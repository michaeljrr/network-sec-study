/* L13 labs: netfilter hooks, iptables rule tester, SSH tunnel builder */
(function () {
  const { $, bind } = CIOT;

  // ---------- hooks ----------
  const PATHS = {
    in: [['NF_INET_PRE_ROUTING', 'PREROUTING (mangle, nat)'], ['routing decision: for me', ''], ['NF_INET_LOCAL_IN', 'INPUT (mangle, filter)'], ['→ local process', '']],
    fwd: [['NF_INET_PRE_ROUTING', 'PREROUTING (mangle, nat)'], ['routing decision: not for me', ''], ['NF_INET_FORWARD', 'FORWARD (mangle, filter)'], ['NF_INET_POST_ROUTING', 'POSTROUTING (mangle, nat)'], ['→ out of the interface', '']],
    out: [['local process', ''], ['NF_INET_LOCAL_OUT', 'OUTPUT (mangle, nat, filter)'], ['routing decision', ''], ['NF_INET_POST_ROUTING', 'POSTROUTING (mangle, nat)'], ['→ out of the interface', '']],
  };
  bind($('#lab-hooks'), () => {
    const p = $('#hk-p').value;
    $('#hk-out').innerHTML = PATHS[p].map(([a, b]) => b ? `<b><code>${a}</code></b> → iptables chain ${b}` : `<span class="muted">${a}</span>`).join('<br>↓<br>') +
      `<br><span class="small">${p === 'in' ? 'To block incoming Telnet: a rule in the filter table\'s INPUT chain (or a module at PRE_ROUTING, like the slide\'s blockTelnet).' : p === 'fwd' ? 'A network firewall (router) filters in FORWARD. The slide\'s PRE_ROUTING module sees these packets too.' : 'Egress rules and the owner match go in OUTPUT: only here is the creating process (and its user) known.'}</span>`;
  });

  // ---------- iptables ----------
  const PKTS = [
    { d: 'SSH from 10.0.2.9 to us', chain: 'INPUT', p: 'tcp', dport: 22, sport: 51000, s: '10.0.2.9', st: 'NEW' },
    { d: 'HTTP from 10.0.2.9 to us', chain: 'INPUT', p: 'tcp', dport: 80, sport: 51001, s: '10.0.2.9', st: 'NEW' },
    { d: 'Telnet from 10.0.2.9 to us', chain: 'INPUT', p: 'tcp', dport: 23, sport: 51002, s: '10.0.2.9', st: 'NEW' },
    { d: 'ping from 10.0.2.9', chain: 'INPUT', p: 'icmp', s: '10.0.2.9', st: 'NEW' },
    { d: 'DNS reply from 8.8.8.8', chain: 'INPUT', p: 'udp', sport: 53, dport: 40001, s: '8.8.8.8', st: 'ESTABLISHED' },
    { d: 'loopback packet', chain: 'INPUT', p: 'tcp', dport: 631, sport: 40002, s: '127.0.0.1', i: 'lo', st: 'NEW' },
    { d: 'web server reply to 1.2.3.4 (our port 80 → their 50000)', chain: 'OUTPUT', p: 'tcp', sport: 80, dport: 50000, s: '10.0.2.7', st: 'ESTABLISHED', uid: 'www' },
    { d: 'reply to our outgoing HTTPS (443 → 52000)', chain: 'INPUT', p: 'tcp', sport: 443, dport: 52000, s: '142.250.4.100', st: 'ESTABLISHED' },
    { d: 'our DNS query to 8.8.8.8', chain: 'OUTPUT', p: 'udp', dport: 53, sport: 40001, s: '10.0.2.7', st: 'NEW', uid: 'seed' },
    { d: 'user seed telnets out', chain: 'OUTPUT', p: 'tcp', dport: 23, sport: 40100, s: '10.0.2.7', st: 'NEW', uid: 'seed' },
  ];
  function parseRules(txt) {
    const pol = { INPUT: 'ACCEPT', OUTPUT: 'ACCEPT', FORWARD: 'ACCEPT' }, chains = { INPUT: [], OUTPUT: [], FORWARD: [] }, errs = [];
    txt.split('\n').forEach((line, ln) => {
      const t = line.replace(/^\s*iptables\s+/, '').replace(/#.*$/, '').trim().split(/\s+/).filter(Boolean);
      if (!t.length) return;
      if (t[0] === '-P') { if (chains[t[1]] && /^(ACCEPT|DROP)$/.test(t[2])) pol[t[1]] = t[2]; else errs.push(`line ${ln + 1}: bad -P`); return; }
      if (t[0] !== '-A' && t[0] !== '-I') { errs.push(`line ${ln + 1}: start with -P, -A or -I`); return; }
      const chain = t[1]; if (!chains[chain]) { errs.push(`line ${ln + 1}: unknown chain ${chain}`); return; }
      let i = 2, pos = null; if (t[0] === '-I' && /^\d+$/.test(t[2])) { pos = +t[2]; i = 3; }
      const r = { text: line.trim() };
      for (; i < t.length; i++) {
        const k = t[i], v = t[i + 1];
        if (k === '-p') { r.p = v; i++; } else if (k === '--dport') { r.dport = +v; i++; } else if (k === '--sport') { r.sport = +v; i++; }
        else if (k === '-s') { r.s = v; i++; } else if (k === '-i') { r.i = v; i++; } else if (k === '-m') { i++; }
        else if (k === '--ctstate') { r.st = v.split(','); i++; } else if (k === '--uid-owner') { r.uid = v; i++; }
        else if (k === '-j') { r.j = v; i++; } else { errs.push(`line ${ln + 1}: unsupported “${k}”`); }
      }
      if (!r.j) { errs.push(`line ${ln + 1}: missing -j`); return; }
      if (r.uid && chain !== 'OUTPUT') errs.push(`line ${ln + 1}: --uid-owner only works in OUTPUT (incoming packets have no owner)`);
      if (pos) chains[chain].splice(pos - 1, 0, r); else chains[chain].push(r);
    });
    return { pol, chains, errs };
  }
  const match = (r, p) => (!r.p || r.p === p.p) && (r.dport === undefined || r.dport === p.dport) && (r.sport === undefined || r.sport === p.sport) &&
    (!r.s || r.s === p.s) && (!r.i || r.i === p.i) && (!r.st || r.st.includes(p.st)) && (!r.uid || r.uid === p.uid);
  bind($('#lab-ipt'), () => {
    const { pol, chains, errs } = parseRules($('#ip-rules').value);
    const rows = PKTS.map(p => {
      const list = chains[p.chain]; let v = null, why = '';
      for (let k = 0; k < list.length; k++) if (match(list[k], p)) { v = list[k].j; why = `rule ${k + 1}: <code>${list[k].text}</code>`; break; }
      if (!v) { v = pol[p.chain]; why = `no rule matched → default policy ${v}`; }
      const ok = v === 'ACCEPT';
      return `<tr style="${ok ? 'background:var(--good-soft)' : ''}"><td>${p.chain}</td><td>${p.d} <span class="small muted">[${p.st}]</span></td><td><b class="${ok ? 'good-text' : 'bad-text'}">${v}</b></td><td class="small">${why}</td></tr>`;
    });
    $('#ip-out').innerHTML = (errs.length ? `<div class="output bad-text small">${errs.join('<br>')}</div>` : '') +
      `<table><tr><th>Chain</th><th>Packet [conntrack state]</th><th>Verdict</th><th>Why</th></tr>${rows.join('')}</table>
      <p class="small muted">Try: add <code>-A INPUT -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT</code> so replies to our own HTTPS connections get in, or <code>-I OUTPUT 1 -m owner --uid-owner seed -j DROP</code>.</p>`;
  });

  // ---------- SSH tunnel ----------
  bind($('#lab-ssh'), () => {
    const m = $('#ss-m').value, lp = $('#ss-lp').value, t = $('#ss-t').value.trim(), srv = $('#ss-s').value.trim();
    $('#ss-tl').style.display = m === 'L' ? '' : 'none';
    const [th, tp] = t.split(':');
    $('#ss-out').innerHTML = m === 'L'
      ? `<code>ssh -L ${lp}:${t} ${srv}</code><br>Your machine listens on localhost:${lp}. Anything sent there travels inside the encrypted SSH connection to <b>${srv.split('@').pop()}</b>, which opens a normal connection to <b>${th}:${tp || '?'}</b>. Connect with e.g. <code>telnet localhost ${lp}</code>. The firewall sees only SSH (port 22) to ${srv.split('@').pop()}, which it allows.`
      : `<code>ssh -D ${lp} -C ${srv}</code><br>Your machine runs a <b>SOCKS proxy</b> on localhost:${lp}; every destination is reached through ${srv.split('@').pop()} (-C compresses). Point the browser's SOCKS setting at localhost:${lp}. Only applications that speak SOCKS can use it.`;
  });
})();
