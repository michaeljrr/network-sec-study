/* Guest lecture labs: honeypot design sorting, CPS state-entanglement invariants */
(function () {
  const { $, bind, matchGame } = CIOT;

  matchGame($('#hp-game'), {
    buckets: [{ id: 'low', label: 'Low interaction' }, { id: 'high', label: 'High interaction' }, { id: 'client', label: 'Client-side' }, { id: 'place', label: 'Placement / containment' }],
    items: [
      { text: 'Fake Telnet banner that logs passwords', bucket: 'low', why: 'Emulated service: cheap, shallow evidence.' },
      { text: 'Fast to deploy, narrow attack surface', bucket: 'low', why: 'The low-interaction trade-off.' },
      { text: 'Real Linux shell with a file system', bucket: 'high', why: 'Attackers can run commands: rich evidence, costly.' },
      { text: 'Captures malware the attacker downloads and runs', bucket: 'high', why: 'Needs real execution.' },
      { text: '11 real IoT devices behind 40 public IPs', bucket: 'high', why: 'SUTD\'s honeypot used real devices.' },
      { text: 'Crawler that visits malicious websites', bucket: 'client', why: 'Client-side honeypots go looking for attacks.' },
      { text: 'Block outbound traffic from the decoy', bucket: 'place', why: 'Containment: don\'t let it attack others.' },
      { text: 'Inside the LAN to spot lateral movement', bucket: 'place', why: 'Internal placement.' },
      { text: 'Reset to a known image after compromise', bucket: 'place', why: 'Containment rule.' },
    ],
  });

  bind($('#lab-inv'), () => {
    const v = id => $('#' + id).value;
    const ans = { 'inv-on-no': 'p', 'inv-on-fl': 'e', 'inv-off-no': 'e', 'inv-off-fl': 'p' };
    const ids = Object.keys(ans);
    if (ids.some(id => !v(id))) { $('#inv-out').innerHTML = 'Mark all four joint states.'; return; }
    const wrong = ids.filter(id => v(id) !== ans[id]);
    if (wrong.length) { $('#inv-out').innerHTML = `<span class="bad-text">${wrong.length} wrong.</span> Hint: a running pump moves water, so the flow meter after it should show flow.`; return; }
    $('#inv-out').innerHTML = `<span class="good-text">Correct.</span> Expected: {On, Flow}, {Off, No flow}. Prohibited: {On, No flow}, {Off, Flow}.<br>
      <b>Invariants</b>: if P101(t) == On then FIT201(t) == Flow; if P101(t) == Off then FIT201(t) == No flow.<br>
      <b>Alerts</b>: if P101(t) == On and FIT201(t) == No flow then Alert (e.g. a spoofed pump status or a blocked pipe); if P101(t) == Off and FIT201(t) == Flow then Alert. <span class="small muted">(In a real plant you would allow a short transition delay.)</span>`;
  });
})();
