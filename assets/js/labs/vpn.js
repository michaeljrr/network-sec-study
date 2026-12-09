/* L15 labs: TUN packet walk, IPsec coverage, circumvention sorting */
(function () {
  const { $, bind, matchGame } = CIOT;

  // ---------- TUN ----------
  bind($('#lab-tun'), () => {
    const d = $('#tn-d').value, r = $('#tn-r').value;
    const viaTun = r === 'all' || d.startsWith('10.0.8.');
    const steps = [`App sends to <b>${d}</b>. The kernel looks up the routing table: ${viaTun ? '<b>tun0</b>' : '<b>eth0</b>'}.`];
    if (!viaTun) {
      steps.push(d.startsWith('157.') ? '<span class="bad-text">The packet leaves on eth0 in the clear; the firewall sees the Facebook IP and drops it.</span> Fix: route it into the tunnel (full tunnel or a route for that prefix).' : 'Sent directly on eth0, outside the VPN (split tunnelling).');
    } else {
      steps.push('The VPN client program <b>reads the IP packet from tun0</b>.');
      steps.push('It encrypts it and adds a MAC, then sends it as the payload of its <b>TLS connection</b> to the VPN server. On the wire: IP(you → VPN server) / TCP 443 / TLS{ IP(you → ' + d + ') / … }.');
      steps.push('The firewall sees only TLS to the VPN server, which it allows.');
      steps.push('The VPN server decrypts and verifies, then <b>writes the inner packet to its own TUN interface</b>; its kernel routes it to ' + d + (d.startsWith('10.0.8.') ? ' on the private network.' : ' on the Internet (NAT to the server\'s address).'));
      steps.push('Replies return to the VPN server and travel back through the tunnel the same way.');
    }
    $('#tn-out').innerHTML = steps.map((s, i) => `${i + 1}. ${s}`).join('<br>');
  });

  // ---------- IPsec ----------
  bind($('#lab-ipsec'), () => {
    const mode = $('#ip-mode').value, pr = $('#ip-proto').value;
    const esp = pr !== 'ah', espAuth = pr === 'esp' || pr === 'both', ah = pr === 'ah' || pr === 'both';
    const segs = [];
    if (mode === 'tunnel') segs.push({ t: 'New IP hdr<br><span class="small">GW A → GW B</span>', k: 'newip' });
    else segs.push({ t: 'IP hdr', k: 'ip' });
    if (ah) segs.push({ t: 'AH hdr', k: 'ah' });
    if (esp) segs.push({ t: 'ESP hdr', k: 'esph' });
    if (mode === 'tunnel') segs.push({ t: 'orig IP hdr<br><span class="small">PC A → PC B</span>', k: 'inner' });
    segs.push({ t: 'TCP hdr', k: 'tcp' }, { t: 'Payload', k: 'pay' });
    if (esp) segs.push({ t: 'ESP trailer', k: 'espt' });
    if (espAuth) segs.push({ t: 'ESP auth', k: 'espa' });
    const encSet = new Set(esp ? ['inner', 'tcp', 'pay', 'espt'] : []);
    const espAuthSet = new Set(espAuth ? ['esph', 'inner', 'tcp', 'pay', 'espt'] : []);
    const ahSet = new Set(ah ? segs.map(s => s.k) : []);
    const html = segs.map(sg => {
      const enc = encSet.has(sg.k), au = espAuthSet.has(sg.k) || ahSet.has(sg.k);
      const outer = sg.k === 'ip' || sg.k === 'newip';
      const bg = enc ? 'var(--accent-soft)' : 'var(--surface)';
      const border = au ? '2px solid var(--good)' : '1px solid var(--border-strong)';
      return `<div style="flex:1;min-width:64px;padding:6px 4px;text-align:center;font-size:.78rem;background:${bg};border:${border};border-radius:4px">${sg.t}${outer && ah ? '<br><span class="small">(immutable fields)</span>' : ''}</div>`;
    }).join('');
    $('#ip-pkt').innerHTML = `<div style="display:flex;gap:3px;flex-wrap:wrap;margin:8px 0">${html}</div><div class="small muted">Blue fill = encrypted · green border = authenticated (integrity)</div>`;
    const notes = [];
    notes.push(mode === 'tunnel' ? 'Tunnel mode: the whole original packet, including the real source and destination, is inside. An observer sees only gateway A ↔ gateway B.' : 'Transport mode: the original IP header stays in front, so the endpoints\' addresses are visible.');
    if (esp) notes.push(`ESP encrypts ${mode === 'tunnel' ? 'the inner IP header, ' : ''}TCP header, payload and trailer${espAuth ? '; its auth tag covers ESP header → trailer but <b>not</b> the outer IP header' : '; without the auth option there is no integrity (malleable)'}.`);
    if (ah) notes.push('AH authenticates the whole packet including the <b>immutable fields of the outer IP header</b> (not TTL or checksum, which change at each hop). AH alone encrypts nothing.');
    notes.push('Because the TCP header is protected, a spoofed TCP RST cannot be injected, unlike with TLS/SSH.');
    $('#ip-out').innerHTML = notes.join('<br>');
  });

  // ---------- censorship sort ----------
  matchGame($('#cens-game'), {
    buckets: [{ id: 'enum', label: 'Naive: censor can enumerate' }, { id: 'parrot', label: 'Parrot (imitates a protocol)' }, { id: 'real', label: 'Runs the real protocol' }, { id: 'detect', label: 'Detection technique' }],
    items: [
      { text: 'VPN servers', bucket: 'enum', why: 'The censor can list and block VPN endpoints.' },
      { text: 'Tor bridges', bucket: 'enum', why: 'Unlisted relays, but still enumerable.' },
      { text: 'SkypeMorph', bucket: 'parrot', why: 'Shapes Tor traffic to look like Skype, misses the TCP control channel.' },
      { text: 'StegoTorus', bucket: 'parrot', why: 'Chops and hides Tor traffic in HTTP/Skype-like streams.' },
      { text: 'CensorSpoofer', bucket: 'parrot', why: 'CCS\'12 parrot system.' },
      { text: 'FreeWave', bucket: 'real', why: 'Real VoIP calls carrying modem-encoded data.' },
      { text: 'Cover Your ACKs', bucket: 'detect', why: 'VoIP tolerates loss, data doesn\'t: drop a few packets and watch.' },
      { text: 'Deep packet inspection', bucket: 'detect', why: 'The censor\'s general tool for spotting protocols.' },
    ],
  });
})();
