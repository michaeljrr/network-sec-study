/* L17 labs: partition + outmine, eclipse probability, Erebus timing */
(function () {
  const { $, bind, num, fmt, plot } = CIOT;

  bind($('#lab-part'), () => {
    const a = Math.min(100, Math.max(0, num('#pt-a'))), k = Math.max(1, num('#pt-k') | 0), N = Math.max(1, num('#pt-n') | 0);
    const each = (100 - a) / k;
    const wins = a > each;
    // probability the attacker mines N blocks before one partition does (race to N, binomial)
    const p = a / (a + each);
    let P = 0; // P(attacker reaches N first) = sum_{j=0}^{N-1} C(N-1+j, j) p^N (1-p)^j
    let c = 1; for (let j = 0; j < N; j++) { if (j > 0) c = c * (N - 1 + j) / j; P += c * Math.pow(p, N) * Math.pow(1 - p, j); }
    $('#pt-out').innerHTML = `Honest power split into ${k} partition${k > 1 ? 's' : ''} of <b>${fmt(each, 3)}%</b> each vs attacker <b>${fmt(a, 3)}%</b>.<br>` +
      (wins ? `<span class="bad-text">The attacker outmines every partition</span> (${fmt(a, 3)}% &gt; ${fmt(each, 3)}%): its chain becomes the longest. ` : `Each partition still outmines the attacker. `) +
      `Chance the attacker finds ${N} blocks before a given partition does: <b>${fmt(100 * P, 3)}%</b>.<br><span class="small muted">Without partitioning the attacker would need more than 50% of the total.</span>`;
  });

  bind($('#lab-ecl'), () => {
    const f = Math.min(100, Math.max(0, num('#ec-f'))) / 100, n = Math.max(1, num('#ec-n') | 0);
    const xs = [], ys = [];
    for (let x = 0; x <= 100; x += 1) { xs.push(x); ys.push(100 * Math.pow(x / 100, n)); }
    plot($('#ec-plot'), { height: 220, xlabel: 'attacker share of addrman entries f (%)', ylabel: 'P(all outgoing attacker) %', ylim: [0, 100], series: [{ x: xs, y: ys, label: `f^${n}` }], points: [{ x: 100 * f, y: 100 * Math.pow(f, n), label: fmt(100 * Math.pow(f, n), 3) + '%' }] });
    $('#ec-out').innerHTML = `If each outgoing peer is drawn independently and a fraction f = ${fmt(100 * f, 3)}% of candidates are the attacker's, P(all ${n} are the attacker's) = f^${n} = <b>${fmt(100 * Math.pow(f, n), 3)}%</b>. Even 90% gives only ${fmt(100 * Math.pow(0.9, n), 3)}%, which is why Eclipse also needs the restart + 117 incoming slots, and why selection bias towards fresh timestamps mattered. <span class="badge-extra">Extra</span> simplified model.`;
  });

  bind($('#lab-ereb'), () => {
    const T = Math.max(1, num('#er-t')), r = Math.max(0.001, num('#er-r')), s = Math.min(100, Math.max(0.1, num('#er-s'))) / 100;
    const perDay = r * 30 * 24; // per 2 min → per day
    const days = T / (perDay * s);
    $('#er-out').innerHTML = `${fmt(perDay, 0)} IPs/day move from New to Tried; ${fmt(100 * s, 3)}% are shadow IPs → ${fmt(perDay * s, 0)} shadow IPs/day. To place ${fmt(T, 0)} of them: about <b>${fmt(days, 3)} days</b> (${fmt(days / 7, 3)} weeks). <span class="small muted">The paper measured 5–6 weeks; reachable honest IPs can't be evicted (test-before-evict), so the attacker waits for unreachable ones to go.</span>`;
  });
})();
