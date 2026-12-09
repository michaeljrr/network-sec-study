/* L14 labs: BGP route selection/export, longest-prefix hijack with RPKI */
(function () {
  const { $, $$, h, bind } = CIOT;

  // ---------- route selection ----------
  const ROUTES = [
    { from: 'AS 4323', rel: 'provider', path: '4323 2828 D', igp: 10 },
    { from: 'AS 7473', rel: 'peer', path: '7473 D', igp: 20 },
    { from: 'AS 9000', rel: 'customer', path: '9000 3356 2828 D', igp: 5 },
  ];
  const tab = $('#sel-tab');
  ROUTES.forEach((r, i) => {
    const sel = h('select', { 'data-i': i }, ...['customer', 'peer', 'provider'].map(v => h('option', { value: v, selected: v === r.rel }, v)));
    const path = h('input', { type: 'text', value: r.path, 'data-i': i, style: 'width:180px' });
    const igp = h('input', { type: 'number', value: r.igp, 'data-i': i, style: 'width:70px' });
    tab.append(h('tr', null, h('td', null, r.from), h('td', null, sel), h('td', null, path), h('td', null, igp)));
  });
  const PREF = { customer: 3, peer: 2, provider: 1 };
  bind($('#lab-sel'), () => {
    const rows = $$('#sel-tab tr').slice(1).map((tr, i) => {
      const [sel, path, igp] = tr.querySelectorAll('select, input');
      const p = path.value.trim().split(/\s+/).filter(Boolean);
      return { i, from: ROUTES[i].from, rel: sel.value, len: p.length, path: p.join(' '), igp: +igp.value };
    });
    const sorted = rows.slice().sort((a, b) => PREF[b.rel] - PREF[a.rel] || a.len - b.len || a.igp - b.igp || a.i - b.i);
    const best = sorted[0], second = sorted[1];
    const reason = PREF[best.rel] !== PREF[second.rel] ? `highest local preference (${best.rel} route; customers pay you)` : best.len !== second.len ? `same preference, shortest AS path (${best.len} hops)` : best.igp !== second.igp ? 'same preference and length, lowest IGP cost' : 'tie broken by router ID';
    const exportTo = best.rel === 'customer' ? 'customers, peers and providers (a customer route earns money wherever it is used)' : 'your <b>customers only</b> (carrying traffic for a peer or provider route to other peers/providers earns nothing)';
    $('#sel-out').innerHTML = `Best route: <b>via ${best.from}</b>, path <code>${best.path}</code>, because of ${reason}.<br>You advertise <code>YOU ${best.path}</code> to ${exportTo}.`;
  });

  // ---------- hijack ----------
  const ipNum = ip => ip.split('.').reduce((a, o) => a * 256 + (+o), 0) >>> 0;
  const inPref = (ip, pref) => { const [b, l] = pref.split('/'); const len = +l; const mask = len ? (0xFFFFFFFF << (32 - len)) >>> 0 : 0; return ((ipNum(ip) & mask) >>> 0) === ((ipNum(b) & mask) >>> 0); };
  bind($('#lab-hijack'), () => {
    const ip = $('#hj-ip').value.trim(), a = $('#hj-a').value, rpki = $('#hj-rpki').checked;
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) { $('#hj-out').innerHTML = 'Enter an IPv4 address.'; return; }
    const table = [{ pref: '208.65.152.0/22', origin: 36561, path: '3356 36561', who: 'YouTube (legitimate)' }];
    if (a === 'same') table.push({ pref: '208.65.152.0/22', origin: 17557, path: '3491 17557', who: 'Pakistan Telecom' });
    if (a === 'more') table.push({ pref: '208.65.153.0/24', origin: 17557, path: '3491 17557', who: 'Pakistan Telecom' });
    if (a === 'onehop') table.push({ pref: '208.65.152.0/22', origin: 36561, path: '17557 36561', who: 'Pakistan Telecom (fake link)', short: true });
    const notes = [];
    const valid = r => {
      if (!rpki) return true;
      const len = +r.pref.split('/')[1];
      if (r.origin !== 36561) { notes.push(`${r.pref} from origin AS ${r.origin}: <span class="good-text">RPKI invalid (wrong origin), dropped</span>.`); return false; }
      if (len > 22) { notes.push(`${r.pref}: <span class="good-text">RPKI invalid (longer than the ROA's max length /22), dropped</span>.`); return false; }
      return true;
    };
    const usable = table.filter(valid);
    if (rpki && a === 'onehop') notes.push('The one-hop route has the correct origin AS 36561, so <span class="bad-text">RPKI accepts it</span>; only BGPsec (path signatures) would reject “17557 36561”.');
    const matches = usable.filter(r => inPref(ip, r.pref));
    let txt = notes.length ? notes.join('<br>') + '<br>' : '';
    if (!matches.length) { txt += 'No route covers this address.'; $('#hj-out').innerHTML = txt; return; }
    const maxLen = Math.max(...matches.map(r => +r.pref.split('/')[1]));
    const cands = matches.filter(r => +r.pref.split('/')[1] === maxLen);
    const pick = cands.length > 1 ? cands.slice().sort((x, y) => x.path.split(' ').length - y.path.split(' ').length || (x.short ? -1 : 1))[0] : cands[0];
    txt += `Longest matching prefix: <b>/${maxLen}</b>${cands.length > 1 ? ` (${cands.length} routes; the shorter AS path wins${a === 'same' ? ', so only part of the Internet is fooled' : ''})` : ''}. Traffic goes to <b>${pick.who}</b> via <code>${pick.path}</code>.`;
    if (pick.who.startsWith('Pakistan')) txt += ` <span class="bad-text">Hijacked.</span>${a === 'same' ? ' Two origins for one prefix: a detectable <b>MOAS</b> anomaly.' : a === 'more' ? ' A more-specific prefix beats the real one everywhere it spreads: YouTube 2008.' : ' No MOAS anomaly: the origin looks right.'}`;
    $('#hj-out').innerHTML = txt;
  });
})();
