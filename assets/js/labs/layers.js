/* L3 labs: encapsulation explorer, ARP poisoning simulator */
(function () {
  const { $, $$, h, bind } = CIOT;

  // ---------- encapsulation ----------
  const APPS = {
    http: { t: 'TCP', port: '80', data: 'GET /index.html HTTP/1.1', proto: 6 },
    dns: { t: 'UDP', port: '53', data: 'query A www.example.com', proto: 17 },
    telnet: { t: 'TCP', port: '23', data: "'p' (one password character, in clear text)", proto: 6 },
    ping: { t: null, data: 'ICMP echo request (type 8)', proto: 1 },
  };
  bind($('#lab-encap'), () => {
    const a = APPS[$('#e-app').value], L = +$('#e-layer').value;
    const seg = (cls, txt, flex) => `<span class="${cls}" style="flex:${flex};padding:6px 8px;border-radius:4px;font-size:.8rem;border:1px solid var(--border-strong)">${txt}</span>`;
    const parts = [];
    if (L <= 2) parts.push(seg('', '<b>Ethernet header</b><br>dst MAC · src MAC · type 0x0800', 1.3));
    if (L <= 3) parts.push(seg('', `<b>IP header</b><br>src IP · dst IP · TTL · protocol ${a.proto}`, 1.3));
    if (L <= 4 && a.t) parts.push(seg('', `<b>${a.t} header</b><br>src port · dst port ${a.port}${a.t === 'TCP' ? ' · seq · ack · flags' : ' · length'}`, 1.3));
    parts.push(seg('', `<b>${a.t ? 'Application data' : 'ICMP message'}</b><br>${a.data}`, 2));
    if (L <= 2) parts.push(seg('', '<b>Frame footer</b><br>CRC checksum', 0.8));
    const who = { 2: 'A sniffer in promiscuous mode on the LAN sees the whole frame. Without encryption everything to the right is readable.', 3: 'A router reads the IP header to forward the packet (and decrements TTL), then wraps it in a new link-layer frame for the next hop.', 4: 'The transport layer delivers the payload to the right port (process).', 7: 'The application sees only its own data.' }[L];
    $('#e-out').innerHTML = `<div style="display:flex;gap:4px;flex-wrap:wrap;margin:6px 0">${parts.join('')}</div><div class="output small">${who}${!a.t ? ' ICMP is a network-layer protocol carried directly in IP (protocol 1), so there is no port.' : ''}</div>`;
  });

  // ---------- ARP poisoning ----------
  const MAC = { V: 'aa:aa:aa:00:00:10', S: 'bb:bb:bb:00:01:00', A: 'cc:cc:cc:00:00:66' };
  const IP = { V: '192.168.1.10', S: '192.168.1.100', A: '192.168.1.66' };
  let st;
  function reset() { st = { cache: { V: {}, S: {}, A: { [IP.V]: MAC.V, [IP.S]: MAC.S } }, staticV: false, log: [] }; }
  function log(t) { st.log.unshift(t); }
  function render() {
    const name = { V: 'Victim .10', S: 'Server .100', A: 'Attacker .66' };
    $('#a-cache').innerHTML = ['V', 'S', 'A'].map(k => {
      const rows = Object.entries(st.cache[k]).map(([ip, mac]) => {
        const bad = (ip === IP.S && mac === MAC.A) || (ip === IP.V && mac === MAC.A);
        return `<div class="mono">${ip} → <span class="${bad ? 'bad-text' : ''}">${mac}</span>${bad ? ' (poisoned)' : ''}${k === 'V' && st.staticV && ip === IP.S ? ' [static]' : ''}</div>`;
      }).join('') || '<div class="muted">empty</div>';
      return `<b>${name[k]}</b>${rows}`;
    }).join('<hr style="border:0;border-top:1px solid var(--border);margin:6px 0">');
    $('#a-log').innerHTML = st.log.map(t => `<div style="margin-bottom:6px">${t}</div>`).join('');
  }
  function act(a) {
    if (a === 'reset') reset();
    else if (a === 'resolve') {
      log('Victim broadcasts <b>"Who has 192.168.1.100? Tell 192.168.1.10"</b>. Every host on the LAN receives it.');
      if (!st.staticV) st.cache.V[IP.S] = st.cache.V[IP.S] || MAC.S;
      st.cache.S[IP.V] = st.cache.S[IP.V] || MAC.V; // server learns the requester
      log('Server replies <b>"192.168.1.100 is at ' + MAC.S + '"</b>. Both caches now hold the real MACs.');
    } else if (a === 'poisonV') {
      if (st.staticV) { log('Spoofed reply "192.168.1.100 is at ' + MAC.A + '" sent to the victim, but the entry is <b>static</b>, so it is ignored. <span class="good-text">Defence works</span> (but static entries are unmanageable on big networks).'); }
      else { st.cache.V[IP.S] = MAC.A; log('Attacker sends an <b>unsolicited</b> reply to the victim: "192.168.1.100 is at ' + MAC.A + '". ARP is stateless and unauthenticated, so the victim <span class="bad-text">overwrites its cache</span>.'); }
    } else if (a === 'poisonS') { st.cache.S[IP.V] = MAC.A; log('Attacker tells the server "192.168.1.10 is at ' + MAC.A + '". <span class="bad-text">Server cache poisoned</span>: replies now go to the attacker too.'); }
    else if (a === 'telnet') {
      const m = st.cache.V[IP.S];
      if (!m) { log('The victim has no ARP entry for the server yet, so it would broadcast an ARP request first (step 1).'); }
      else if (m === MAC.A) {
        log(`Victim sends the Telnet packet to IP 192.168.1.100 but in a frame for MAC <b>${MAC.A}</b>. The switch delivers it to the <b>attacker</b>, who reads the clear-text password and forwards the frame to the real server (IP forwarding on).` +
          (st.cache.S[IP.V] === MAC.A ? ' The server\'s replies also pass through the attacker: <span class="bad-text">full man in the middle</span>.' : ' The server\'s replies still go straight to the victim (only one direction is intercepted).'));
      } else log('Victim sends the frame to the server\'s real MAC. The switch forwards it only to the server\'s port, so the attacker sees <span class="good-text">nothing</span>, even in promiscuous mode.');
    } else if (a === 'static') { st.staticV = !st.staticV; if (st.staticV) st.cache.V[IP.S] = MAC.S; log('Static ARP entry on the victim ' + (st.staticV ? '<b>on</b>: 192.168.1.100 is pinned to the server\'s real MAC.' : '<b>off</b>.')); }
    render();
  }
  $$('#lab-arp [data-a]').forEach(b => b.addEventListener('click', () => act(b.dataset.a)));
  reset(); render();
})();
