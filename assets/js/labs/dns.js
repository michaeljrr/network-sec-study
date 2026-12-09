/* L7–L8 labs: iterative resolution with cache, poisoning odds, bailiwick / forged reply checker */
(function () {
  const { $, bind, num, fmt } = CIOT;

  // ---------- iterative resolution ----------
  let cache = {}, clock = 0;
  function resolve() {
    const name = $('#r-name').value.trim().toLowerCase().replace(/\.$/, '');
    const labels = name.split('.').filter(Boolean);
    if (labels.length < 2) { $('#r-out').innerHTML = 'Enter a name like www.example.com.'; return; }
    clock += 1;
    const tld = labels[labels.length - 1], dom = labels.slice(-2).join('.');
    const steps = [];
    let sent = 0;
    if (cache[name]) steps.push(`Cache hit: <b>${name}</b> → ${cache[name]}. No packets sent.`);
    else {
      if (!cache['.' + tld]) { steps.push(`1. Ask a <b>root server</b> (a.root-servers.net) for ${name} → referral: “.${tld} is served by these TLD nameservers”.`); cache['.' + tld] = 'NS cached'; sent++; }
      else steps.push(`1. Root step skipped: the .${tld} nameservers are cached.`);
      if (!cache[dom]) { steps.push(`2. Ask the <b>.${tld} TLD server</b> → referral: “${dom} is served by ns1.${dom}”.`); cache[dom] = 'NS cached'; sent++; }
      else steps.push(`2. TLD step skipped: ${dom}'s nameserver is cached.`);
      const ip = '93.184.' + (name.length * 7 % 250) + '.' + (name.charCodeAt(0) * 3 % 250);
      steps.push(`3. Ask <b>ns1.${dom}</b> (authoritative) → answer: ${name} A ${ip}.`); sent++;
      cache[name] = ip;
      steps.push(`Resolver caches the answer (TTL) and returns it to the client. <b>${sent}</b> upstream queries.`);
    }
    steps.push(`<span class="muted">Cached now: ${Object.keys(cache).join(', ')}</span>`);
    $('#r-out').innerHTML = steps.join('<br>') + '<br><span class="small">Try another name in the same domain: only step 3 repeats. This is why the Kaminsky attack can make the resolver ask example.com\'s server again and again.</span>';
  }
  $('#r-go').addEventListener('click', resolve);
  $('#r-flush').addEventListener('click', () => { cache = {}; $('#r-out').innerHTML = 'Cache flushed.'; });
  resolve();

  // ---------- poisoning odds ----------
  bind($('#lab-kam'), () => {
    const n = Math.max(1, num('#k-n')), rate = Math.max(0.001, num('#k-rate')), ttl = Math.max(1, num('#k-ttl'));
    const space = $('#k-port').checked ? 2 ** 32 : 2 ** 16;
    const p = Math.min(1, n / space);
    const attempts50 = p >= 1 ? 1 : Math.log(0.5) / Math.log(1 - p);
    const tNaive = attempts50 * ttl, tKam = attempts50 / rate;
    const human = s => s < 120 ? fmt(s, 3) + ' s' : s < 7200 ? fmt(s / 60, 3) + ' min' : s < 172800 ? fmt(s / 3600, 3) + ' h' : s < 3.15e7 * 2 ? fmt(s / 86400, 3) + ' days' : fmt(s / 3.15e7, 3) + ' years';
    $('#k-out').innerHTML = `Guess space ${space === 2 ** 16 ? '2^16 (ID only)' : '2^32 (ID × source port)'}. Each attempt wins with p = ${n}/${fmt(space, 0)} = ${fmt(p, 4)}.<br>
      Attempts for a 50% chance: ln 0.5 / ln(1 − p) ≈ <b>${fmt(attempts50, 3)}</b>.<br>
      <b>Naive attack</b> (same name, one try per TTL expiry): ≈ <b>${human(tNaive)}</b>.<br>
      <b>Kaminsky</b> (fresh random name each try, ${fmt(rate, 3)} tries/s): ≈ <b>${human(tKam)}</b>.<br>
      <span class="small muted">Random names remove the cache wait; port randomisation multiplies the work by 65,536.</span>`;
  });

  // ---------- bailiwick ----------
  bind($('#lab-bail'), () => {
    const errs = [];
    if ($('#b-src').value.trim() !== '199.43.135.53') errs.push('source IP is not the nameserver that was queried');
    if (num('#b-port') !== 33333) errs.push('destination port does not match the query\'s source port 33333');
    if ($('#b-id').value.trim().replace(/^0x/i, '').toUpperCase() !== '1A2B') errs.push('transaction ID does not match 0x1A2B');
    if ($('#b-q').value.trim().toLowerCase() !== 'xyz123.example.com') errs.push('question section does not match');
    if (errs.length) { $('#b-out').innerHTML = `<span class="good-text">Rejected</span>: ${errs.join('; ')}. The genuine reply (or a timeout) wins.`; return; }
    const zone = 'example.com'; // the queried server is authoritative for example.com
    const inZone = n => n === zone || n.endsWith('.' + zone);
    const out = ['All header fields match, so the reply is <b>accepted as genuine</b> (it arrived first).'];
    const am = /^\s*(\S+)\s+NS\s+(\S+)\s*$/i.exec($('#b-auth').value);
    let nsHost = null;
    if (am) {
      const z = am[1].toLowerCase().replace(/\.$/, ''); nsHost = am[2].toLowerCase().replace(/\.$/, '');
      if (inZone(z)) out.push(`Authority <code>${z} NS ${nsHost}</code>: inside the server's bailiwick (example.com), so it is <b>cached</b>. ${nsHost.endsWith('attacker32.com') ? '<span class="bad-text">The attacker now controls every name under ' + z + '.</span>' : ''}`);
      else out.push(`Authority <code>${z} NS …</code>: <b>discarded</b>, ${z} is outside example.com's zone (bailiwick rule).`);
    } else out.push('Authority: write it as “zone NS host”.');
    const ad = /^\s*(\S+)\s+A\s+(\S+)\s*$/i.exec($('#b-add').value);
    if (ad) {
      const host = ad[1].toLowerCase().replace(/\.$/, '');
      if (inZone(host)) out.push(`Additional <code>${host} A ${ad[2]}</code>: in zone, cached as glue.`);
      else out.push(`Additional <code>${host} A ${ad[2]}</code>: out of zone, <b>not trusted</b>. The resolver looks up ${host} itself${host.endsWith('attacker32.com') ? ' (and the attacker\'s own server will happily answer, so the NS record above is what matters)' : ''}.`);
    }
    $('#b-out').innerHTML = out.join('<br>');
  });
})();
