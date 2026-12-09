/* Crypto labs: keystream reuse, ECB/CBC/CTR picture, Diffie-Hellman (+MITM), toy RSA, birthday bound */
(function () {
  const { $, h, s, bind, num, cssVar, fmt, mulberry32, plot } = CIOT;
  const hex = b => b.toString(16).toUpperCase().padStart(2, '0');
  const bytes = t => Array.from(new TextEncoder().encode(t));
  const show = arr => arr.map(hex).join(' ');
  const printable = arr => arr.map(b => (b >= 32 && b < 127 ? String.fromCharCode(b) : '·')).join('');

  // ---------- keystream reuse ----------
  bind($('#lab-xor'), () => {
    const p1 = bytes($('#x-p1').value), p2 = bytes($('#x-p2').value);
    const n = Math.max(p1.length, p2.length);
    while (p1.length < n) p1.push(32); while (p2.length < n) p2.push(32);
    const rng = mulberry32(num('#x-k') | 0);
    const ks = Array.from({ length: n }, () => Math.floor(rng() * 256));
    const c1 = p1.map((b, i) => b ^ ks[i]), c2 = p2.map((b, i) => b ^ ks[i]);
    const x = c1.map((b, i) => b ^ c2[i]);
    const rec = x.map((b, i) => b ^ p1[i]);
    $('#x-out').innerHTML =
      `keystream    ${show(ks)}<br>c1 = p1⊕ks   ${show(c1)}<br>c2 = p2⊕ks   ${show(c2)}<br>` +
      `c1 ⊕ c2      ${show(x)}<br>p1 ⊕ p2      ${show(p1.map((b, i) => b ^ p2[i]))}  ← identical: the key cancelled<br>` +
      `<b>(c1⊕c2)⊕p1 = ${printable(rec)}</b>  ← the attacker recovers p2 without the key`;
  });

  // ---------- block modes picture ----------
  const PICS = {
    lock: ['00000000', '00111100', '01000010', '01000010', '11111111', '11100111', '11100111', '11111111'],
    x: ['10000001', '01000010', '00100100', '00011000', '00011000', '00100100', '01000010', '10000001'],
    stripes: ['11110000', '11110000', '00001111', '00001111', '11110000', '11110000', '00001111', '00001111'],
  };
  // toy 32-bit "block cipher": a keyed mixing permutation (not secure, only for the picture)
  function E(k, x) {
    let v = (x ^ Math.imul(k, 0x9E3779B1)) >>> 0;
    for (let r = 0; r < 4; r++) { v = Math.imul(v ^ (v >>> 15), 0x2C1B3C6D) >>> 0; v = (v + k * 0x85EBCA6B) >>> 0; v ^= v >>> 13; }
    return v >>> 0;
  }
  function grid(box, vals, colorOf) {
    const n = 8, c = 22;
    const svg = s('svg', { viewBox: `0 0 ${n * c} ${n * c}`, width: n * c, height: n * c });
    vals.forEach((v, i) => svg.append(s('rect', { x: (i % n) * c, y: Math.floor(i / n) * c, width: c - 1, height: c - 1, fill: colorOf(v) })));
    box.innerHTML = ''; const w = h('div', { class: 'chart' }); w.append(svg); box.append(w);
  }
  function drawModes() {
    const mode = $('#m-mode').value, key = num('#m-key') | 0;
    const pic = PICS[$('#m-pic').value].join('').split('').map(Number);
    const P = pic.map(b => (b ? 0x11111111 : 0x22222222)); // two distinct plaintext block values
    const iv = E(key, 0xABCDEF), C = [];
    P.forEach((p, j) => {
      if (mode === 'ECB') C.push(E(key, p));
      else if (mode === 'CBC') C.push(E(key, (p ^ (j ? C[j - 1] : iv)) >>> 0));
      else C.push((E(key, (iv + j) >>> 0) ^ p) >>> 0);
    });
    grid($('#m-plain'), pic, b => (b ? cssVar('--text') : cssVar('--surface-2')));
    grid($('#m-cipher'), C, v => `hsl(${v % 360},${45 + (v >>> 9) % 40}%,${35 + (v >>> 17) % 35}%)`);
    const distinct = new Set(C).size;
    $('#m-out').innerHTML = mode === 'ECB'
      ? `<b>ECB: only ${distinct} distinct ciphertext blocks.</b> Equal plaintext blocks give equal ciphertext blocks, so the shape is still visible. Deterministic → not semantically secure.`
      : `<b>${mode}: ${distinct} distinct ciphertext blocks out of 64.</b> ${mode === 'CBC' ? 'Each block is XORed with the previous ciphertext block (and the IV) before encryption' : 'Each block is XORed with E(K, IV + j), a different keystream block per position'}, so equal plaintext blocks look unrelated.`;
    CIOT.remember($('#m-cipher'), drawModes);
  }
  bind($('#lab-modes'), drawModes);

  // ---------- Diffie-Hellman ----------
  const modpow = (b, e, m) => { b = BigInt(b); e = BigInt(e); m = BigInt(m); let r = 1n; b %= m; while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; } return r; };
  const isPrime = n => { if (n < 2) return false; for (let i = 2; i * i <= n; i++) if (n % i === 0) return false; return true; };
  bind($('#lab-dh'), () => {
    const p = num('#d-p') | 0, g = num('#d-g') | 0, a = num('#d-a') | 0, b = num('#d-b') | 0, m = num('#d-m') | 0;
    if (!isPrime(p) || p > 1e7) { $('#d-out').innerHTML = '<span class="bad-text">p must be a prime (up to 10 million for this demo).</span>'; return; }
    const A = modpow(g, a, p), B = modpow(g, b, p), M = modpow(g, m, p);
    if (!$('#d-mitm').checked) {
      $('#d-out').innerHTML = `Alice sends g^a = ${g}^${a} mod ${p} = <b>${A}</b>. Bob sends g^b = ${g}^${b} mod ${p} = <b>${B}</b>.<br>
        Alice computes B^a = ${B}^${a} mod ${p} = <b>${modpow(B, a, p)}</b>; Bob computes A^b = ${A}^${b} mod ${p} = <b>${modpow(A, b, p)}</b>. Same key.<br>
        <span class="small muted">An eavesdropper sees p, g, ${A} and ${B}; finding a or b needs a discrete log (easy here, infeasible with 2048-bit p).</span>`;
    } else {
      $('#d-out').innerHTML = `Mallory intercepts both messages and sends her own g^m = <b>${M}</b> to each side.<br>
        Alice's key = M^a = <b>${modpow(M, a, p)}</b> = Mallory's A^m = ${modpow(A, m, p)}.<br>
        Bob's key = M^b = <b>${modpow(M, b, p)}</b> = Mallory's B^m = ${modpow(B, m, p)}.<br>
        <span class="bad-text">Two different keys, both known to Mallory</span>: she decrypts, reads and re-encrypts everything. Nothing in plain DH tells Alice that ${M} did not come from Bob, so the values must be <b>signed</b> (STS, TLS).`;
    }
  });

  // ---------- toy RSA ----------
  function egcd(a, b) { let [r0, r1, s0, s1] = [a, b, 1, 0]; while (r1) { const q = Math.floor(r0 / r1); [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return { g: r0, x: s0 }; }
  bind($('#lab-rsa'), () => {
    const p = num('#r-p') | 0, q = num('#r-q') | 0, e = num('#r-e') | 0, M = num('#r-m') | 0;
    if (!isPrime(p) || !isPrime(q) || p === q || p * q > 1e7) { $('#r-out').innerHTML = '<span class="bad-text">Pick two different primes p and q (N up to 10 million).</span>'; return; }
    const N = p * q, phi = (p - 1) * (q - 1);
    const { g, x } = egcd(e, phi);
    if (g !== 1) { $('#r-out').innerHTML = `N = ${N}, φ(N) = ${phi}. <span class="bad-text">gcd(e, φ) = ${g} ≠ 1, so e has no inverse. Pick another e.</span>`; return; }
    const d = ((x % phi) + phi) % phi;
    if (M < 0 || M >= N) { $('#r-out').innerHTML = `N = ${N}: the message must satisfy 0 ≤ M &lt; N.`; return; }
    const C = modpow(M, e, N), back = modpow(C, d, N), sig = modpow(M, d, N), ver = modpow(sig, e, N);
    $('#r-out').innerHTML = `N = ${p}·${q} = <b>${N}</b>, φ(N) = ${p - 1}·${q - 1} = <b>${phi}</b>. d = e^−1 mod φ = <b>${d}</b> (check: ${e}·${d} = ${e * d} = ${Math.floor(e * d / phi)}·${phi} + 1).<br>
      Public key (e, N) = (${e}, ${N}); private key d = ${d}.<br>
      Encrypt: C = ${M}^${e} mod ${N} = <b>${C}</b>. Decrypt: ${C}^${d} mod ${N} = <b>${back}</b> ${back === BigInt(M) ? '✓' : '✗'}<br>
      Sign: σ = ${M}^${d} mod ${N} = <b>${sig}</b>. Verify: σ^${e} mod ${N} = ${ver} ${ver === BigInt(M) ? '✓ equals M' : '✗'}`;
  });

  // ---------- birthday ----------
  function drawBday() {
    const n = Math.max(1, num('#b-n')), x = num('#b-x');
    const N = Math.pow(2, n);
    const P = lx => { const k = Math.pow(2, lx); return 1 - Math.exp(-k * (k - 1) / (2 * N)); };
    const xs = [], ys = [];
    for (let t = Math.max(0, n / 2 - 6); t <= n / 2 + 4; t += 0.05) { xs.push(t); ys.push(P(t)); }
    plot($('#b-plot'), { height: 230, xlabel: 'log2(number of hashes k)', ylabel: 'P(collision)', ylim: [0, 1],
      series: [{ x: xs, y: ys, label: `n = ${n} bits` }],
      vlines: [{ x: n / 2 + Math.log2(1.1774), label: '50%' }, { x: n / 2 + Math.log2(2.146), label: '90%' }],
      points: [{ x, y: P(x), label: fmt(100 * P(x), 2) + '%' }] });
    const k50 = 1.1774 * Math.pow(2, n / 2);
    $('#b-out').innerHTML = `With k = 2^${x} = ${fmt(Math.pow(2, x), 0)} hashes, P(collision) ≈ 1 − e^(−k²/2N) = <b>${fmt(100 * P(x), 3)}%</b>.<br>
      50% point: 1.17·2^(${n}/2) ≈ <b>${fmt(k50, 3)}</b> hashes. A preimage would need ~2^(${n}−1) = ${fmt(Math.pow(2, n - 1), 3)} tries.`;
  }
  bind($('#lab-bday'), drawBday);
})();
