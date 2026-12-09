/* Extra labs: port scan responses */
(function () {
  const { $, bind } = CIOT;
  const R = {
    syn: { open: ['SYN+ACK', 'The scanner answers RST instead of completing the handshake (half-open), so many old services never logged it.'], closed: ['RST', 'Port closed.'], filtered: ['nothing (or ICMP unreachable)', 'A firewall dropped the SYN.'] },
    connect: { open: ['SYN+ACK, then the scanner completes with ACK and closes', 'Needs no raw sockets (no root), but the full connection is logged.'], closed: ['RST', 'Port closed.'], filtered: ['nothing', 'Dropped by a firewall; the scanner times out.'] },
    fin: { open: ['nothing', 'An RFC-compliant stack ignores a stray FIN on an open port.'], closed: ['RST', 'Closed ports answer RST, so "no answer" means open or filtered. Windows answers RST either way, so this scan fails there.'], filtered: ['nothing', 'Indistinguishable from open.'] },
    udp: { open: ['usually nothing (or a reply if the payload made sense)', 'UDP has no handshake, so silence is ambiguous.'], closed: ['ICMP port unreachable (type 3, code 3)', 'The only clear signal; hosts rate-limit these, so UDP scans are slow.'], filtered: ['nothing', 'Looks like open: reported as "open|filtered".'] },
  };
  bind($('#lab-scan'), () => {
    const [resp, note] = R[$('#sc-t').value][$('#sc-p').value];
    $('#sc-out').innerHTML = `Target replies: <b>${resp}</b>. ${note}`;
  });
})();
