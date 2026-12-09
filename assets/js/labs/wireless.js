/* L18 labs: WEP CRC bit-flip, IV repeat timing, KNOB brute force */
(function () {
  const { $, bind, num, fmt, mulberry32 } = CIOT;
  const hex = b => b.toString(16).toUpperCase().padStart(2, '0');
  const bytes = t => Array.from(new TextEncoder().encode(t));
  // linear CRC-32 (reflected poly 0xEDB88320, init 0, no final xor) → linear over XOR
  function crc(arr) { let c = 0; for (const b of arr) { c ^= b; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xEDB88320 : c >>> 1; } return c >>> 0; }
  const crcBytes = c => [c & 255, (c >>> 8) & 255, (c >>> 16) & 255, (c >>> 24) & 255];
  const show = a => a.map(hex).join(' ');

  bind($('#lab-crc'), () => {
    let M = bytes($('#w-m').value), M2 = bytes($('#w-m2').value);
    const n = Math.max(M.length, M2.length); while (M.length < n) M.push(32); while (M2.length < n) M2.push(32);
    const D = M.map((b, i) => b ^ M2[i]);
    const rng = mulberry32(num('#w-k') | 0);
    const ks = Array.from({ length: n + 4 }, () => Math.floor(rng() * 256));
    const plain = M.concat(crcBytes(crc(M)));
    const C = plain.map((b, i) => b ^ ks[i]);
    const patch = D.concat(crcBytes(crc(D)));
    const C2 = C.map((b, i) => b ^ patch[i]);
    const dec = C2.map((b, i) => b ^ ks[i]);
    const decM = dec.slice(0, n), decCrc = dec.slice(n);
    const ok = show(crcBytes(crc(decM))) === show(decCrc);
    $('#w-out').innerHTML =
      `Sent frame  C  = RC4 ⊕ (M ‖ c(M))     ${show(C)}<br>` +
      `Attacker's Δ = M ⊕ M′ (only the change) ${show(D)}<br>` +
      `(Δ ‖ c(Δ))                              ${show(patch)}<br>` +
      `C′ = C ⊕ (Δ ‖ c(Δ))                     ${show(C2)}<br>` +
      `AP decrypts C′ → “${new TextDecoder().decode(new Uint8Array(decM))}”, CRC field ${show(decCrc)}, recomputed ${show(crcBytes(crc(decM)))} → ` +
      (ok ? '<b class="bad-text">CRC valid: forged frame accepted</b>' : '<b>CRC invalid</b>') +
      '<br><span class="small">The attacker needed only Δ: which bytes to change. Here he knows the amount field\'s position; the rest of M stays unknown.</span>';
  });

  bind($('#lab-iv'), () => {
    const b = Math.max(1, num('#iv-b')), s = Math.max(1, num('#iv-s')), r = Math.max(0.001, num('#iv-r'));
    const N = Math.pow(2, b), pps = r * 1e6 / (8 * s);
    const wrap = N / pps, bday = 1.1774 * Math.sqrt(N);
    const human = t => t < 120 ? fmt(t, 3) + ' s' : t < 7200 ? fmt(t / 60, 3) + ' min' : t < 172800 ? fmt(t / 3600, 3) + ' h' : fmt(t / 86400, 3) + ' days';
    $('#iv-out').innerHTML = `${fmt(N, 0)} IVs · ${fmt(pps, 4)} packets/s.<br>Sequential IVs wrap after <b>${human(wrap)}</b>.<br>Random IVs: 50% chance of a repeat after ≈ 1.17·√${fmt(N, 0)} = <b>${fmt(bday, 0)} packets</b> (${human(bday / pps)}).` +
      (b === 24 ? ' <span class="small muted">The slide rounds this to “within 5000 packets”.</span>' : '');
  });

  bind($('#lab-knob'), () => {
    const B = Math.min(16, Math.max(1, num('#kn-b') | 0)), r = Math.max(1, num('#kn-r'));
    const keys = Math.pow(2, 8 * B), t = keys / r;
    const human = t => t < 1 ? fmt(t * 1000, 3) + ' ms' : t < 120 ? fmt(t, 3) + ' s' : t < 7200 ? fmt(t / 60, 3) + ' min' : t < 172800 ? fmt(t / 3600, 3) + ' h' : t < 6.3e7 ? fmt(t / 86400, 3) + ' days' : fmt(t / 3.15e7, 3) + ' years';
    $('#kn-out').innerHTML = `${B}-byte key → 2^${8 * B} = ${fmt(keys, 3)} keys → worst case <b>${human(t)}</b> at ${fmt(r, 3)} guesses/s.` +
      (B === 1 ? ' <span class="bad-text">Real time: this is KNOB.</span>' : B < 7 ? ' Below the new 7-byte minimum.' : ' Meets the post-KNOB minimum (7 bytes).');
  });
})();
