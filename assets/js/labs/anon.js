/* L16 labs: onion build/peel, intersection attack */
(function () {
  const { $, bind } = CIOT;

  bind($('#lab-onion'), () => {
    const n = Math.min(5, Math.max(1, CIOT.num('#on-n') | 0)), m = $('#on-m').value, tor = $('#on-tor').checked, bad = $('#on-bad').value;
    const key = i => (tor ? `k${i}` : `pk(R${i})`);
    // build from the inside out
    let onion = `{${m}}${tor ? '' : '_pk(B)'}`;
    if (tor) onion = m;
    onion = `{B, ${onion}}_${key(n)}`;
    for (let i = n - 1; i >= 1; i--) onion = `{R${i + 1}, ${onion}}_${key(i)}`;
    const lines = [`<b>Alice sends to R1:</b> <code class="no-math">${onion.replace(/_/g, ' ')}</code>`];
    let cur = onion;
    for (let i = 1; i <= n; i++) {
      const next = i < n ? `R${i + 1}` : 'B (Bob)';
      const inner = cur.slice(cur.indexOf(', ') + 2, cur.lastIndexOf('}_'));
      const isBad = (bad === 'first' && i === 1) || (bad === 'last' && i === n) || (bad === 'both' && (i === 1 || i === n));
      const knows = i === 1 ? 'knows <b>Alice\'s IP</b> (she connects to it) and the next hop ' + next : i === n ? `knows the destination <b>${next}</b>${tor ? ' and, without TLS, the content' : ''}, but not Alice` : `knows only the previous hop R${i - 1} and the next hop ${next}`;
      lines.push(`R${i} removes the layer with ${key(i)}: ${knows}.${isBad ? ' <span class="bad-text">(attacker)</span>' : ''}`);
      cur = inner;
    }
    let verdict;
    if (bad === 'both' || (bad !== 'none' && n === 1)) verdict = '<span class="bad-text">The attacker sees both ends: timing correlation links Alice to Bob.</span> This is why Tor\'s threat model excludes an adversary watching entry and exit.';
    else if (bad === 'first') verdict = 'The guard knows Alice is using Tor, but not where her traffic goes.';
    else if (bad === 'last') verdict = 'The exit sees where the traffic goes (and HTTP content) but not who sent it. Use TLS end to end.';
    else verdict = 'No single relay knows both Alice and Bob.';
    $('#on-out').innerHTML = lines.join('<br>') + `<br>${verdict}<br><span class="small muted">${tor ? 'Tor: keys k1…kn were set up hop by hop with Diffie-Hellman, so forwarding needs only fast symmetric crypto.' : 'Original onion routing: one public-key decryption per router per message (slow).'}</span>`;
  });

  bind($('#lab-inter'), () => {
    const sets = [1, 2, 3, 4].map(i => $('#it-' + i).value.split(',').map(s => s.trim().toLowerCase()).filter(Boolean)).filter(s => s.length);
    if (!sets.length) { $('#it-out').innerHTML = 'Enter at least one list.'; return; }
    let cur = new Set(sets[0]); const steps = [`After T1: ${cur.size} suspects`];
    sets.slice(1).forEach((s, i) => { cur = new Set([...cur].filter(x => s.includes(x))); steps.push(`after T${i + 2}: <b>${cur.size}</b> (${[...cur].join(', ') || 'none'})`); });
    $('#it-out').innerHTML = steps.join(' → ') + (cur.size === 1 ? `<br><span class="bad-text">De-anonymised: ${[...cur][0]}.</span> Each extra post multiplies the evidence; Tor can't hide <i>when</i> you are online.` : cur.size === 0 ? '<br>No one was online every time: AnoniBob may use another network.' : '<br>More posts would narrow it further.');
  });
})();
