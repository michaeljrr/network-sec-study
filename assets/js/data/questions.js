/* Question bank. Each entry: { id, topic, kind, title, hw?, extra?, gen(R) }.
   kind: 'num' → { q, ans, tol?(relative, default 0.02), abs?, unit?, sol }
         'text' → { q, ans (string; compare ignores spaces/case), alt?:[], sol }
         'mcq'  → { q, choices:[...], correct: index, sol }   (engine shuffles)
         'open' → { q, sol }  (self-marked)
   hw: 1 marks questions in the style of the official sample paper.            */
(function () {
  const f = (x, d = 3) => CIOT.fmt(x, d);
  const Q = [];
  const add = (id, topic, kind, title, gen, o = {}) => Q.push(Object.assign({ id, topic, kind, title, gen }, o));
  const mcq = (q, right, wrong, sol) => ({ q, choices: [right, ...wrong], correct: 0, sol });
  const modpow = (b, e, m) => { let r = 1n, x = BigInt(b) % BigInt(m), k = BigInt(e); const M = BigInt(m); while (k > 0n) { if (k & 1n) r = r * x % M; x = x * x % M; k >>= 1n; } return Number(r); };
  const gcd = (a, b) => b ? gcd(b, a % b) : a;
  const inv = (a, m) => { let [r0, r1, s0, s1] = [a, m, 1, 0]; while (r1) { const q = Math.floor(r0 / r1); [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; } return ((s0 % m) + m) % m; };

  // ================= CRYPTO (L1–L2) =================
  add('conf-props', 'crypto', 'mcq', 'Properties for confidentiality', () => mcq(
    'Which of the following is a desired property of an encryption scheme <b>for confidentiality</b>?',
    'Semantic security', ['Collision resistance', 'Preimage resistance', 'Non-repudiation'],
    'Confidentiality = the ciphertext reveals nothing about the plaintext: <b>semantic security</b> (randomised encryption, IND-CPA). Collision and preimage resistance are hash properties; non-repudiation comes from signatures; ciphertext integrity is an integrity property (needed for authenticated encryption, not confidentiality itself).'), { hw: 1 });
  add('birthday', 'crypto', 'num', 'Birthday bound for a hash', R => {
    const n = R.pick([32, 40, 48, 64, 80, 128, 160]);
    return { q: `A hash has an n = ${n}-bit output. Roughly how many random inputs must you hash for a 50% chance of a collision? Give log<sub>2</sub> of the number (e.g. 20 for 2<sup>20</sup>).`, ans: n / 2 + Math.log2(1.1774), tol: 0.03, abs: 0.3,
      sol: `Birthday bound: k ≈ 1.17·√(2<sup>n</sup>) = 1.17·2<sup>${n / 2}</sup>, so log<sub>2</sub> k ≈ <b>${f(n / 2 + Math.log2(1.1774), 2)}</b> (≈ ${n / 2}). Preimage attacks need ~2<sup>${n}</sup>.` };
  });
  add('birthday-p', 'crypto', 'num', 'Collision probability', R => {
    const n = R.pick([24, 32, 40]), k = R.pick([1000, 5000, 20000, 100000]);
    const p = 1 - Math.exp(-k * (k - 1) / (2 * Math.pow(2, n)));
    return { q: `${f(k, 0)} values are drawn uniformly from 2<sup>${n}</sup> possibilities. Probability (in %) that at least two are equal?`, ans: 100 * p, tol: 0.03, abs: 0.05, unit: '%',
      sol: `p ≈ 1 − e<sup>−k(k−1)/(2N)</sup> = 1 − e<sup>−${f(k * (k - 1) / (2 * Math.pow(2, n)), 4)}</sup> = <b>${f(100 * p, 3)}%</b>.` };
  });
  add('rsa-d', 'crypto', 'num', 'RSA private exponent', R => {
    const P = [[5, 11], [7, 11], [11, 13], [3, 11], [7, 13], [5, 17], [11, 17], [13, 17]];
    const [p, q] = R.pick(P), phi = (p - 1) * (q - 1);
    const es = [3, 5, 7, 11, 13, 17].filter(e => gcd(e, phi) === 1 && e < phi); const e = R.pick(es);
    const d = inv(e, phi);
    return { q: `RSA with p = ${p}, q = ${q}, e = ${e}. Find the private exponent d (0 &lt; d &lt; φ(n)).`, ans: d, tol: 0, abs: 0.01,
      sol: `n = ${p * q}, φ = (${p}−1)(${q}−1) = ${phi}. Need e·d ≡ 1 (mod ${phi}): d = <b>${d}</b> (check: ${e}·${d} = ${e * d} = ${Math.floor(e * d / phi)}·${phi} + 1).` };
  });
  add('rsa-enc', 'crypto', 'num', 'RSA encryption', R => {
    const [p, q] = R.pick([[5, 11], [7, 11], [11, 13], [7, 13]]), n = p * q, phi = (p - 1) * (q - 1);
    const e = [3, 7, 11, 13].find(x => gcd(x, phi) === 1);
    const m = R.ri(2, n - 2);
    return { q: `RSA public key (n, e) = (${n}, ${e}). Encrypt m = ${m}.`, ans: modpow(m, e, n), tol: 0, abs: 0.01,
      sol: `c = m<sup>e</sup> mod n = ${m}<sup>${e}</sup> mod ${n} = <b>${modpow(m, e, n)}</b> (square-and-multiply). Decrypt with d = ${inv(e, phi)}.` };
  });
  add('dh-key', 'crypto', 'num', 'Diffie-Hellman shared key', R => {
    const p = R.pick([23, 29, 31, 37, 41, 43, 47]), g = R.pick([2, 3, 5]), a = R.ri(3, 15), b = R.ri(3, 15);
    const A = modpow(g, a, p), B = modpow(g, b, p), K = modpow(g, a * b, p);
    return { q: `Diffie-Hellman with p = ${p}, g = ${g}. Alice's secret a = ${a}, Bob's secret b = ${b}. What shared key do they compute?`, ans: K, tol: 0, abs: 0.01,
      sol: `A = g<sup>a</sup> mod p = ${A}, B = g<sup>b</sup> mod p = ${B}. Alice: B<sup>a</sup> mod p = ${K}; Bob: A<sup>b</sup> mod p = ${K}. Key = <b>${K}</b>.` };
  });
  add('dh-mitm', 'crypto', 'open', 'Why plain DH is not enough', () => ({ q: 'Explain how a man in the middle defeats unauthenticated Diffie-Hellman and how TLS prevents it.',
    sol: 'Mallory intercepts g<sup>a</sup> and g<sup>b</sup> and replaces both with g<sup>m</sup>. She shares g<sup>am</sup> with Alice and g<sup>bm</sup> with Bob, decrypting and re-encrypting everything. Neither can tell, because the values are not authenticated. TLS has the server sign its DH share (or the transcript) with the private key of a CA-certified public key, so Mallory can\'t substitute her own value.' }));
  add('xor-reuse', 'crypto', 'text', 'Keystream reuse', R => {
    const m1 = R.ri(0, 255), m2 = R.ri(0, 255), k = R.ri(0, 255);
    const h = x => x.toString(16).toUpperCase().padStart(2, '0');
    return { q: `Two bytes were encrypted with the same keystream byte: c<sub>1</sub> = ${h(m1 ^ k)}, c<sub>2</sub> = ${h(m2 ^ k)} (hex). You know m<sub>1</sub> = ${h(m1)}. What is m<sub>2</sub> (hex)?`, ans: h(m2), alt: ['0x' + h(m2)],
      sol: `c<sub>1</sub> ⊕ c<sub>2</sub> = m<sub>1</sub> ⊕ m<sub>2</sub> = ${h(m1 ^ m2)}. m<sub>2</sub> = ${h(m1 ^ m2)} ⊕ ${h(m1)} = <b>${h(m2)}</b>. The key never had to be found.` };
  });
  add('ecb', 'crypto', 'mcq', 'ECB weakness', () => mcq('Why is ECB mode insecure for most messages?',
    'Identical plaintext blocks encrypt to identical ciphertext blocks', ['It needs a random IV that leaks the key', 'It can\'t be parallelised', 'It requires padding'],
    'ECB is deterministic per block, so patterns survive (the ECB penguin). It isn\'t semantically secure. (ECB does need padding, but that\'s not why it\'s insecure.)'));
  add('mac-sig', 'crypto', 'mcq', 'Non-repudiation', () => mcq('Which primitive provides <b>non-repudiation</b>?',
    'Digital signature', ['HMAC', 'AES-GCM', 'CTR-mode encryption'],
    'With a MAC both parties share the key, so either could have produced the tag. Only the signer holds the private key for a signature.'));
  add('etm', 'crypto', 'open', 'Encrypt-then-MAC', () => ({ q: 'Why is Encrypt-then-MAC preferred over MAC-then-Encrypt?',
    sol: 'The receiver verifies the MAC on the ciphertext before decrypting anything, so forged or modified ciphertexts are rejected without touching the decryption/padding code (no padding-oracle style attacks) and the MAC covers exactly what was sent.' }));
  add('tcb', 'crypto', 'open', 'Trusting trust', () => ({ q: 'What does Ken Thompson\'s "Reflections on Trusting Trust" show about the trusted computing base?',
    sol: 'A compiler can be modified to insert a backdoor into the login program and to re-insert this behaviour when it compiles itself, so the backdoor survives in the binary even after the source is cleaned. You must trust the whole toolchain: keep the TCB small and its provenance known.' }));

  // ================= LAYERS (L3) =================
  add('arp-cause', 'layers', 'mcq', 'Why ARP spoofing works', () => mcq('Why does ARP cache poisoning work?',
    'ARP is stateless and unauthenticated: hosts accept replies they never requested', ['ARP uses TCP without sequence numbers', 'Switches forward ARP to the Internet', 'MAC addresses are encrypted'],
    'Any host can send an ARP reply mapping any IP to its MAC; there\'s no authentication and no check that a request was sent.'));
  add('arp-reach', 'layers', 'mcq', 'Scope of ARP spoofing', () => mcq('Can an attacker on another network poison your ARP cache directly?',
    'No: ARP frames are not routed beyond the local link', ['Yes, with IP spoofing', 'Yes, by sending ARP to your public IP', 'Only over IPv6'],
    'ARP is a link-layer protocol; routers don\'t forward it. The attacker must be on the same LAN.'));
  add('arp-def', 'layers', 'open', 'ARP spoofing defences', () => ({ q: 'Give three countermeasures against ARP cache poisoning.',
    sol: 'Static ARP entries for critical hosts (gateway); ARP spoofing detection (IDS, monitoring duplicate IP/MAC mappings); switch port security / MAC filtering; encrypting traffic end to end (TLS, SSH, IPsec) so a MITM learns nothing useful.' }));
  add('encap', 'layers', 'mcq', 'Encapsulation order', () => mcq('In which order are headers added when an application sends data over Ethernet?',
    'TCP/UDP header, then IP header, then Ethernet header and trailer', ['IP, then TCP, then Ethernet', 'Ethernet, then IP, then TCP', 'TCP, then Ethernet, then IP'],
    'Each layer wraps the one above: segment → packet → frame.'));
  add('mac-bits', 'layers', 'num', 'MAC address size', () => ({ q: 'How many bits long is an Ethernet MAC address?', ans: 48, tol: 0, abs: 0.01, sol: '<b>48 bits</b> (6 bytes); the first 24 bits are the OUI (vendor).' }));

  // ================= SNIFFING (L4) =================
  add('promisc', 'sniffing', 'mcq', 'Promiscuous mode', () => mcq('What does promiscuous mode do?',
    'The NIC passes every frame it sees to the kernel, not only frames for its own MAC', ['It lets the NIC send packets with any source IP', 'It disables encryption on Wi-Fi', 'It turns a switch into a hub'],
    'Normally the NIC drops frames not addressed to it (or broadcast). Wi-Fi\'s equivalent is monitor mode.'));
  add('bpf', 'sniffing', 'mcq', 'Why BPF filters in the kernel', () => mcq('Why are packet capture filters (BPF) applied in the kernel?',
    'Unwanted packets are dropped early instead of being copied to user space', ['So the filter can modify packets', 'Because user space can\'t read IP headers', 'To encrypt captured packets'],
    'Copying every packet to user space is expensive; the compiled BPF program runs on each packet in the kernel.'));
  add('rawsock', 'sniffing', 'mcq', 'Raw sockets', () => mcq('What does a raw socket let a program do that a normal socket doesn\'t?',
    'Build the IP header itself, including a forged source address', ['Receive TCP data without a handshake', 'Bypass the routing table', 'Read other processes\' sockets'],
    'With a raw socket (IPPROTO_RAW, root required) the program fills every header field. That is how spoofing tools work.'));
  add('endian', 'sniffing', 'text', 'Network byte order', R => {
    const port = R.ri(1024, 65535), h = port.toString(16).toUpperCase().padStart(4, '0');
    return { q: `A program writes port ${port} into a UDP header. Which two bytes appear on the wire, in order (hex, e.g. "1F 90")?`, ans: `${h.slice(0, 2)} ${h.slice(2)}`, alt: [h],
      sol: `${port} = 0x${h}. Network order is big-endian, so the most significant byte goes first: <b>${h.slice(0, 2)} ${h.slice(2)}</b>. Forgetting htons() on x86 would send ${h.slice(2)} ${h.slice(0, 2)}.` };
  });
  add('sniffspoof', 'sniffing', 'open', 'Sniff then spoof an ICMP reply', () => ({ q: 'You see an ICMP echo request from 10.0.2.5 to 8.8.8.8 on the LAN. Which fields must your spoofed echo reply copy or swap so the victim\'s ping accepts it?',
    sol: 'IP: source = 8.8.8.8, destination = 10.0.2.5 (swapped). ICMP: type 0 (echo reply), same identifier and sequence number, same data/payload; correct checksums.' }));

  // ================= TCP/IP (L5–L6) =================
  add('classb', 'tcpip', 'mcq', 'Class B network/host bits', () => mcq('For a class B IPv4 address, how many bits are used for the network ID and the host ID?',
    '16 and 16', ['8 and 16', '16 and 8', '24 and 8'],
    'Class B starts with 10, covers 128.0.0.0–191.255.255.255, default mask /16: <b>16 network bits and 16 host bits</b>. (Class A: 8/24, class C: 24/8.)'), { hw: 1 });
  add('ipclass', 'tcpip', 'mcq', 'IP address class', R => {
    const c = R.pick(['A', 'B', 'C']); const first = c === 'A' ? R.ri(1, 126) : c === 'B' ? R.ri(128, 191) : R.ri(192, 223);
    const a = `${first}.${R.ri(0, 255)}.${R.ri(0, 255)}.${R.ri(1, 254)}`;
    const others = ['A', 'B', 'C', 'D'].filter(x => x !== c);
    return mcq(`Which class is ${a}?`, `Class ${c}`, others.map(x => `Class ${x}`), `First octet ${first}: A = 0–127, B = 128–191, C = 192–223, D = 224–239 (multicast). → <b>class ${c}</b> (default /${c === 'A' ? 8 : c === 'B' ? 16 : 24}).`);
  });
  add('hosts', 'tcpip', 'num', 'Hosts in a prefix', R => {
    const p = R.ri(20, 30);
    return { q: `How many usable host addresses does a /${p} IPv4 network have?`, ans: Math.pow(2, 32 - p) - 2, tol: 0, abs: 0.01,
      sol: `2<sup>${32 - p}</sup> addresses minus the network and broadcast addresses = <b>${Math.pow(2, 32 - p) - 2}</b>.` };
  });
  add('spoof-dos', 'tcpip', 'mcq', 'DoS attacks using IP spoofing', () => mcq('Which of the following (D)DoS attack strategies utilise IP spoofing?',
    'All of the above (SYN flooding, Smurf, amplification)', ['SYN flooding only', 'Smurf attack only', 'None of the above'],
    'SYN floods spoof random sources so replies go nowhere and the attacker hides; Smurf spoofs the <i>victim\'s</i> address to a broadcast address; amplification spoofs the victim\'s address to servers with big replies.'), { hw: 1 });
  add('amp', 'tcpip', 'num', 'Amplification attack bandwidth', R => {
    const req = R.pick([40, 60, 64, 80]), rep = R.pick([480, 1500, 3000, 4000]), up = R.pick([10, 50, 100]);
    return { q: `An attacker sends ${up} Mbit/s of ${req}-byte spoofed requests; each makes a server send a ${rep}-byte reply to the victim. Traffic at the victim (Mbit/s)?`, ans: up * rep / req, unit: 'Mbit/s',
      sol: `Amplification factor = ${rep}/${req} = ${f(rep / req, 3)}. Victim receives ${up} × ${f(rep / req, 3)} = <b>${f(up * rep / req, 3)} Mbit/s</b>.` };
  });
  add('synflood', 'tcpip', 'num', 'SYN flood queue', R => {
    const Qn = R.pick([128, 256, 1024]), t = R.pick([30, 60, 75]);
    return { q: `A server keeps at most ${Qn} half-open connections and drops each after ${t} s without an ACK. Minimum spoofed SYN rate (per second) to keep the queue full?`, ans: Qn / t, unit: 'SYN/s',
      sol: `Each slot is busy for ${t} s, so ${Qn}/${t} = <b>${f(Qn / t, 3)} SYN/s</b> keeps it full: a tiny rate, which is why SYN floods are cheap.` };
  });
  add('syncookie', 'tcpip', 'open', 'How SYN cookies stop SYN floods', () => ({ q: 'How does a SYN cookie prevent a SYN flooding attack?',
    sol: 'Instead of storing the half-open connection in a queue, the server encodes it in its initial sequence number: a keyed hash of the source and destination IPs and ports and a time value (plus the MSS). It keeps no state, so the queue can\'t fill. A legitimate client returns ACK = cookie + 1; the server recomputes the hash, verifies it, and only then creates the connection.' }), { hw: 1 });
  add('syncookie-bits', 'tcpip', 'mcq', 'SYN cookie layout', () => mcq('How are the 32 bits of a Linux SYN cookie split?',
    '5 bits time counter, 3 bits MSS index, 24 bits keyed hash', ['16 bits port, 16 bits hash', '8 bits time, 24 bits random', '32 bits of the client\'s ISN + 1'],
    't mod 32 (5 bits) · MSS encoding (3 bits) · 24-bit MAC over the addresses, ports and t.'));
  add('rst-window', 'tcpip', 'mcq', 'Forging a RST', R => {
    const seq = R.ri(1e8, 4e9), w = R.pick([8192, 29200, 65535]);
    const ok = seq + R.ri(1, w - 1);
    return mcq(`The receiver expects seq ${seq} and its window is ${w} bytes. Which spoofed RST sequence number tears the connection down?`, String(ok), [String(seq - R.ri(10, 500)), String(seq + w + R.ri(10, 5000)), String(seq + 2 * w)],
      `A RST is accepted if its sequence number is inside the receive window [${seq}, ${seq + w}). Only <b>${ok}</b> is. (Modern stacks accept an exact match only and answer a challenge ACK otherwise <span class="badge-extra">Extra</span>.)`);
  });
  add('ssh-rst', 'tcpip', 'mcq', 'RST against SSH', () => mcq('Can a TCP RST attack kill an SSH connection?',
    'Yes: SSH encrypts above TCP, so the TCP header is not protected', ['No: SSH encrypts the TCP header', 'No: SSH uses UDP', 'Only if the attacker knows the SSH key'],
    'SSH (like TLS) protects the payload only. IPsec would authenticate the TCP header and stop it.'));
  add('hijack', 'tcpip', 'open', 'TCP session hijacking', () => ({ q: 'Describe a TCP session hijacking attack on a Telnet session and what the attacker needs.',
    sol: 'The attacker (who can sniff, e.g. on the LAN) learns the current sequence/ack numbers, then spoofs a segment from the client with the next expected sequence number containing a command (e.g. a reverse shell). The server executes it. Needs: client/server IPs and ports, correct seq (in window) and ack. Afterwards client and server are desynchronised (ACK storm). Defence: encryption/integrity (SSH, IPsec), random ISNs against blind attacks.' }));
  add('qian', 'tcpip', 'num', 'Off-path sequence inference', R => {
    const bits = R.pick([16, 24, 32]);
    return { q: `An off-path attacker can test "is the sequence number below x?" once per round (yes/no from a shared counter). How many rounds to find a ${bits}-bit sequence number exactly?`, ans: bits, tol: 0, abs: 0.01,
      sol: `Binary search halves the range each round: log<sub>2</sub>(2<sup>${bits}</sup>) = <b>${bits}</b> rounds. (Qian et al.: ~32 rounds, under a second, with malware reading the phone\'s global counters.)` };
  });
  add('smurf', 'tcpip', 'num', 'Smurf amplification', R => {
    const hosts = R.ri(20, 250), rate = R.pick([1, 2, 5]);
    return { q: `An attacker sends ${rate} Mbit/s of ICMP echo requests to a broadcast address with ${hosts} hosts, spoofing the victim's IP. Roughly how much reply traffic hits the victim (Mbit/s)?`, ans: rate * hosts, unit: 'Mbit/s',
      sol: `Every host replies once per request: ${rate} × ${hosts} = <b>${rate * hosts} Mbit/s</b>. Fix: routers must not forward directed broadcasts; hosts can ignore broadcast pings.` };
  });

  // ================= DNS (L7–L8) =================
  add('dns-field', 'dns', 'mcq', 'Random field in DNS', () => mcq('Which field of a DNS message contains a random number that must be copied into the response?',
    'The transaction (query) ID in the DNS header', ['The TTL of the answer', 'The class field', 'The Authority section'],
    'The 16-bit transaction ID. (The UDP source port is also randomised since Kaminsky, but it is a UDP field.)'), { hw: 1 });
  add('dns-poison-open', 'dns', 'open', 'Remote DNS cache poisoning and Kaminsky', () => ({ q: '(a) Why does randomness make remote DNS cache poisoning difficult? (b) How does the Kaminsky attack work?',
    sol: '(a) The attacker must guess the transaction ID (and port) and answer before the real name server. If it fails once, the real answer is cached and the attacker can\'t retry for that name until the TTL expires. (b) Kaminsky queries a different non-existent subdomain each time (random.example.com), so nothing is cached and the resolver always asks again. The forged replies don\'t poison the answer; they put the attacker\'s name server in the <b>Authority</b> section (and its IP in Additional), so one success hijacks the whole example.com zone.' }), { hw: 1 });
  add('kaminsky-odds', 'dns', 'num', 'Kaminsky success chance', R => {
    const k = R.pick([50, 100, 200, 500]), port = R.pick([false, true]);
    const space = port ? Math.pow(2, 32) : 65536;
    const per = 1 - Math.pow(1 - k / space, 1);
    const rounds = R.pick([100, 1000]);
    const p = 1 - Math.pow(1 - k / space, rounds);
    return { q: `Kaminsky attack: each round the attacker forges ${k} replies with random IDs${port ? ' and the resolver randomises its source port too' : ' (fixed source port)'}. Probability (%) of success within ${rounds} rounds?`, ans: 100 * p, tol: 0.03, abs: 0.001, unit: '%',
      sol: `Guess space ${port ? '2<sup>16</sup> IDs × 2<sup>16</sup> ports = 2<sup>32</sup>' : '2<sup>16</sup> = 65,536 IDs'}. Per round p = ${k}/${space === 65536 ? '65,536' : '2<sup>32</sup>'} = ${f(per, 4)}. Over ${rounds} fresh names: 1 − (1 − p)<sup>${rounds}</sup> = <b>${f(100 * p, 4)}%</b>. Kaminsky works because every round is a fresh name (no caching).` };
  });
  add('bailiwick', 'dns', 'mcq', 'Bailiwick check', () => mcq('A resolver asks for www.example.com and gets an Authority record for bank.com in the reply. What does a bailiwick check do?',
    'Discards it: the server answering for example.com may not give records for bank.com', ['Caches it with a short TTL', 'Forwards the reply to bank.com for checking', 'Accepts it if the transaction ID matches'],
    'Records outside the zone being queried are out of bailiwick and ignored, limiting what one forged reply can poison.'));
  add('dnssec', 'dns', 'mcq', 'What DNSSEC provides', () => mcq('What does DNSSEC provide?',
    'Integrity and origin authentication of DNS records', ['Confidentiality of DNS queries', 'Anonymity of the client', 'DDoS protection for root servers'],
    'DNSSEC signs records with a chain of trust from the root. Queries and answers are still readable: use DoT/DoH for confidentiality.'));
  add('dot-port', 'dns', 'num', 'DNS over TLS port', () => ({ q: 'Which TCP port does DNS over TLS (DoT) use?', ans: 853, tol: 0, abs: 0.01, sol: '<b>853</b> (DoH uses 443, inside normal HTTPS).' }));
  add('local-dns', 'dns', 'mcq', 'Local DNS attack', () => mcq('Why is DNS spoofing much easier for an attacker on the same LAN as the resolver?',
    'It can sniff the query and copy the transaction ID and port', ['DNS is not used on LANs', 'LAN packets bypass the cache', 'The resolver trusts LAN IPs'],
    'Sniffing removes the guessing: the attacker only has to answer before the real server.'));

  // ================= WEB (L9–L10) =================
  add('forum-vuln', 'web', 'mcq', 'Unsanitised forum input', () => mcq('A web forum does not filter or sanitise user input. Which attack is it vulnerable to?',
    'XSS', ['TCP session hijacking', 'CORS', 'ARP spoofing'],
    'Unsanitised input that is shown to other users can contain script: (stored) <b>XSS</b>. CSRF is about missing request tokens, not input sanitising; CORS is a mechanism, not an attack.'), { hw: 1 });
  add('xss-types', 'web', 'open', 'Reflected vs stored XSS; Samy', () => ({ q: 'Describe the main differences between reflected XSS and stored XSS. Which type is the Samy worm, and why?',
    sol: 'Reflected (non-persistent): the script is part of the request (e.g. a crafted link) and the site echoes it back in the response; the victim must be tricked into clicking. Stored (persistent): the script is saved on the server (a post, a profile) and runs in the browser of everyone who views that page. Samy is <b>stored XSS</b>: the code was stored in Samy\'s MySpace profile, ran for every viewer, and copied itself into their profiles.' }), { hw: 1 });
  add('origin', 'web', 'mcq', 'Same origin?', R => {
    const opts = [['http://a.com/x', 'http://a.com/y/z', true, 'Same scheme, host and port; the path doesn\'t matter.'], ['https://a.com', 'http://a.com', false, 'Different scheme.'], ['http://a.com', 'http://a.com:8080', false, 'Different port (80 vs 8080).'], ['http://a.com', 'http://www.a.com', false, 'Different host.'], ['https://a.com:443/p', 'https://a.com/q', true, '443 is the default HTTPS port.']];
    const [x, y, same, why] = R.pick(opts);
    return { q: `Are <code>${x}</code> and <code>${y}</code> the same origin?`, choices: ['Yes', 'No'], correct: same ? 0 : 1, sol: `Origin = scheme + host + port. ${why} → <b>${same ? 'same' : 'different'}</b>.` };
  });
  add('csrf-def', 'web', 'mcq', 'CSRF defence', () => mcq('Why does a secret token in each form stop CSRF?',
    'The attacker\'s page can\'t read the token from the target site (same-origin policy), so its forged request lacks it', ['The token encrypts the cookie', 'Browsers refuse to send forms with tokens cross-site', 'The token expires before the attacker can use it'],
    'The forged request still carries the cookies, but not the token, which the server checks. XSS breaks this because injected script runs in the site\'s origin and can read the token.'));
  add('csrf-what', 'web', 'open', 'CSRF', () => ({ q: 'Explain a CSRF attack and why the victim\'s browser makes it work.',
    sol: 'The logged-in victim visits the attacker\'s page, which contains a request to the target site (an auto-submitted form or an img tag for GET). The browser attaches the target site\'s cookies to the request automatically, so the server sees an authenticated request from the victim (e.g. add friend, transfer money). Defences: secret tokens, SameSite cookies, checking Referer/Origin.' }));
  add('cors', 'web', 'mcq', 'CORS', () => mcq('A script on https://app.com reads a JSON response from https://api.com. What must api.com send?',
    'Access-Control-Allow-Origin: https://app.com (or *)', ['Content-Security-Policy: default-src *', 'Set-Cookie with SameSite=None', 'Nothing: SOP allows reading JSON'],
    'CORS lets the server opt in. For credentialed requests it must name the origin (not *) and send Access-Control-Allow-Credentials: true.'));
  add('csp', 'web', 'mcq', 'CSP against XSS', () => mcq('How does a Content Security Policy that disallows inline scripts stop most XSS?',
    'Injected script inside the page (inline) won\'t run; only scripts from allow-listed sources do', ['It encodes all user input', 'It blocks cookies from JavaScript', 'It forces HTTPS'],
    'CSP separates code from data: the server says where code may come from.'));
  add('xss-filter', 'web', 'mcq', 'Why filters fail', () => mcq('A site removes every "&lt;script&gt;" string from input once. Which input still runs?',
    '&lt;scr&lt;script&gt;ipt&gt;alert(1)&lt;/scr&lt;/script&gt;ipt&gt;', ['&amp;lt;script&amp;gt;alert(1)', '"alert(1)"', '&lt;b&gt;alert(1)&lt;/b&gt;'],
    'Removing the inner tag joins the outer pieces into a working &lt;script&gt;. Also &lt;img onerror=…&gt; needs no script tag at all. Encoding output is more reliable than filtering input.'));

  // ================= PKI / TLS (L11–L12) =================
  add('ca-spof', 'pki', 'mcq', 'PKI weakest link', () => mcq('Why is a single compromised CA a problem for every website?',
    'Any trusted CA can issue a certificate for any domain', ['CAs share one private key', 'Browsers only trust one CA', 'Certificates can\'t be revoked'],
    'Browsers trust hundreds of roots equally, so the system is as strong as the weakest one. Certificate Transparency makes rogue certificates visible.'));
  add('ct', 'pki', 'mcq', 'Certificate Transparency', () => mcq('What does Certificate Transparency achieve?',
    'Every issued certificate is logged publicly, so domain owners can detect rogue certificates', ['It encrypts certificates', 'It replaces CAs with a blockchain', 'It revokes certificates automatically'],
    'Append-only Merkle-tree logs; browsers require a signed certificate timestamp (promise of inclusion); monitors watch for certificates for their domains.'));
  add('merkle', 'pki', 'num', 'Merkle inclusion proof size', R => {
    const n = R.pick([8, 16, 1024, 65536, 1048576]);
    return { q: `A CT log is a Merkle tree with ${f(n, 0)} certificates. How many sibling hashes does an inclusion proof contain?`, ans: Math.log2(n), tol: 0, abs: 0.01,
      sol: `One sibling per level: log<sub>2</sub>(${f(n, 0)}) = <b>${Math.log2(n)}</b>.` };
  });
  add('sslstrip', 'pki', 'mcq', 'SSL stripping defence', () => mcq('Which mechanism defeats SSL stripping on a site the user has visited before?',
    'HSTS', ['OCSP stapling', 'Certificate pinning on the server', 'A longer RSA key'],
    'HSTS makes the browser go straight to HTTPS for max-age seconds, so there\'s no HTTP request to intercept. The HSTS preload list covers the very first visit.'));
  add('downgrade', 'pki', 'open', 'TLS downgrade', () => ({ q: 'What is a TLS downgrade attack and what stops it?',
    sol: 'A MITM modifies or blocks the handshake so client and server agree on an old protocol version or weak cipher suite that the attacker can break. Defences: the Finished messages MAC the whole handshake transcript (detects tampering), the TLS_FALLBACK_SCSV signal against fallback retries, and TLS 1.3 (signed transcript, no weak suites).' }));
  add('revocation', 'pki', 'mcq', 'OCSP stapling', () => mcq('What problem does OCSP stapling solve?',
    'Clients needn\'t contact the CA (privacy, latency, availability); the server attaches a fresh signed OCSP response', ['Certificates no longer need to expire', 'It hides the server name', 'It replaces the certificate chain'],
    'Plain OCSP leaks which sites you visit to the CA and soft-fails when the CA is unreachable; CRLs are big and stale.'));

  // ================= FIREWALL (L13) =================
  add('fw-types', 'firewall', 'mcq', 'Firewall type', R => {
    const [d, a] = R.pick([['blocks packets to port 23 based on header fields only', 'Packet filter'], ['allows inbound packets only if they belong to a connection started inside', 'Stateful firewall'], ['blocks HTTP requests whose URL contains a banned word', 'Application (proxy) firewall']]);
    return mcq(`A firewall ${d}. Which type is it?`, a, ['Packet filter', 'Stateful firewall', 'Application (proxy) firewall', 'Egress-only NAT'].filter(x => x !== a).slice(0, 3), `<b>${a}</b>. Packet filter: per-packet headers; stateful: connection tracking; proxy: understands the application protocol.`);
  });
  add('hook', 'firewall', 'mcq', 'Netfilter hook', R => {
    const [d, a] = R.pick([['a packet arriving for a local process, after routing', 'INPUT'], ['a packet passing through the machine to another host', 'FORWARD'], ['a packet generated by a local process', 'OUTPUT'], ['every incoming packet, before the routing decision', 'PREROUTING']]);
    return mcq(`Which Netfilter hook sees ${d}?`, a, ['INPUT', 'FORWARD', 'OUTPUT', 'PREROUTING', 'POSTROUTING'].filter(x => x !== a).slice(0, 3), `<b>${a}</b>. Path: PREROUTING → routing → INPUT (local) or FORWARD → POSTROUTING; local output: OUTPUT → POSTROUTING.`);
  });
  add('ipt-order', 'firewall', 'mcq', 'iptables rule order', () => mcq('Rules: (1) -A INPUT -p tcp --dport 22 -j DROP, (2) -A INPUT -s 10.0.0.5 -j ACCEPT. Does an SSH packet from 10.0.0.5 get through?',
    'No: rule 1 matches first and drops it', ['Yes: ACCEPT always wins', 'Yes: more specific rules win', 'It depends on the default policy'],
    'Rules are checked top-down and the first match with a terminating target (ACCEPT/DROP) decides. The policy applies only if nothing matched.'));
  add('ssh-tunnel', 'firewall', 'mcq', 'SSH tunnel direction', () => mcq('Inside a company that blocks facebook.com, you run <code>ssh -L 8000:www.facebook.com:80 user@home</code>. Where does the traffic to Facebook leave from?',
    'From the home machine', ['From the company firewall', 'From your laptop directly', 'From Facebook\'s SSH server'],
    'Local forwarding: localhost:8000 → (encrypted SSH) → home → www.facebook.com:80. The firewall sees only SSH to home. -D gives a general SOCKS proxy; -R forwards the other way (evades ingress filtering).'));
  add('stateful-adv', 'firewall', 'open', 'Stateful vs packet filter', () => ({ q: 'Give one attack a stateless packet filter lets through that a stateful firewall blocks, and one weakness of stateful firewalls.',
    sol: 'A spoofed TCP ACK (or RST) packet that matches an "allow established/high ports" rule but belongs to no connection; a stateful firewall checks it against its connection table and drops it. Weakness: the state table itself can be exhausted (DoS), and it still can\'t see application content.' }));

  // ================= ROUTING (L14) =================
  add('lpm', 'routing', 'mcq', 'Longest prefix wins', () => mcq('YouTube announces 208.65.152.0/22; Pakistan Telecom announces 208.65.153.0/24. Where does traffic to 208.65.153.238 go?',
    'To Pakistan Telecom: the /24 is more specific', ['To YouTube: it announced first', 'To whichever AS path is shorter', 'It is load-balanced between them'],
    'Routers forward by longest-prefix match, so a more-specific announcement captures the traffic everywhere it spreads (2008 YouTube outage).'));
  add('export', 'routing', 'mcq', 'BGP export policy', R => {
    const [from, to, ok] = R.pick([['a customer', 'a peer', true], ['a peer', 'another peer', false], ['a provider', 'a peer', false], ['a provider', 'a customer', true], ['a peer', 'a provider', false], ['a customer', 'a provider', true]]);
    return { q: `Does an AS export a route learnt from ${from} to ${to}?`, choices: ['Yes', 'No'], correct: ok ? 0 : 1,
      sol: `Routes from customers go to everyone (they pay); routes from peers or providers go only to customers (no free transit). → <b>${ok ? 'yes' : 'no'}</b>.` };
  });
  add('rpki', 'routing', 'mcq', 'What RPKI checks', () => mcq('What does RPKI route-origin validation check?',
    'That the origin AS is authorised (by a signed ROA) to announce the prefix and length', ['That every AS on the path is genuine', 'That BGP sessions are encrypted', 'That the shortest path is used'],
    'RPKI checks the origin only; a forged path ending in the right origin still passes. BGPsec signs the path.'));
  add('intercept', 'routing', 'open', 'Hijack vs interception', () => ({ q: 'What is the difference between a BGP prefix hijack that blackholes traffic and an interception attack?',
    sol: 'Blackholing: the attacker attracts the traffic and drops it (outage, noticed quickly). Interception: the attacker attracts it, reads or modifies it, and forwards it to the real destination over a path it kept clean, so communication keeps working and the victim may not notice.' }));

  // ================= VPN (L15) =================
  add('ipsec-mode', 'vpn', 'mcq', 'IPsec mode', R => {
    const [d, a] = R.pick([['the original IP header is replaced by a gateway\'s outer header, hiding the internal addresses', 'Tunnel mode'], ['the original IP header is kept and only the transport header and data are protected', 'Transport mode']]);
    return mcq(`In which IPsec mode is ${d}?`, a, [a === 'Tunnel mode' ? 'Transport mode' : 'Tunnel mode', 'AH-only mode', 'IKE mode'], `<b>${a}</b>. Tunnel: gateway to gateway (site VPN); transport: host to host.`);
  });
  add('ah-esp', 'vpn', 'mcq', 'AH vs ESP', () => mcq('Which IPsec protocol gives confidentiality?',
    'ESP', ['AH', 'IKE', 'Both AH and ESP'],
    'AH authenticates (including the outer IP header, which breaks with NAT) but doesn\'t encrypt. ESP encrypts and can authenticate the payload.'));
  add('tun', 'vpn', 'mcq', 'TUN interface', () => mcq('In a TLS/SSL VPN, what does the VPN client read from the TUN interface?',
    'Whole IP packets that the OS routed into the tunnel', ['Ethernet frames', 'TLS records', 'Only TCP payloads'],
    'TUN is a virtual layer-3 interface: routing sends packets there, the program encrypts them and sends them through its TLS/UDP connection. TAP would give layer-2 frames.'));
  add('parrot', 'vpn', 'open', 'Censorship circumvention', () => ({ q: 'Why are plain VPNs and Tor bridges easy for a censor to block, and what do parrot systems try instead?',
    sol: 'The censor can enumerate VPN servers and even unlisted bridges and block their IPs or fingerprint their protocols with DPI. Parrot systems (SkypeMorph, StegoTorus, CensorSpoofer) imitate a popular protocol whose blocking would cause collateral damage. But imitation is imperfect, so they remain distinguishable; running the real protocol (FreeWave over VoIP) is better but still detectable through different error tolerance and packet lengths.' }));

  // ================= ANON (L16) =================
  add('mix', 'anon', 'mcq', 'Chaum mix guarantee', () => mcq('An adversary sees every message entering and leaving a cascade of mixes. When is anonymity still guaranteed?',
    'If at least one mix in the cascade is honest', ['Only if all mixes are honest', 'Only if messages are padded to equal size and no mix is honest', 'Never'],
    'One honest mix that batches and reorders breaks the link between inputs and outputs.'));
  add('tor-knows', 'anon', 'mcq', 'What a Tor relay knows', R => {
    const [d, a] = R.pick([['guard (entry)', 'The client\'s IP and the middle relay'], ['middle relay', 'Only the previous and next relays'], ['exit relay', 'The destination (and content if unencrypted), not the client']]);
    return mcq(`In a 3-hop Tor circuit, what does the ${d} know?`, a, ['The client\'s IP and the destination', 'Only the previous and next relays', 'The client\'s IP and the middle relay', 'The destination (and content if unencrypted), not the client'].filter(x => x !== a).slice(0, 3), `<b>${a}</b>. No single relay knows both ends.`);
  });
  add('tor-sym', 'anon', 'mcq', 'Why Tor is fast', () => mcq('Why does Tor have much lower latency than a Chaum mixnet?',
    'It sets up symmetric keys per hop once (DH) and doesn\'t batch/delay messages', ['It skips encryption on the middle hop', 'It uses UDP only', 'It routes through only one relay'],
    'Public-key operations happen only at circuit setup; afterwards relays use symmetric crypto and forward immediately. The price: timing correlation is possible.'));
  add('intersect', 'anon', 'num', 'Intersection attack', R => {
    const N = R.pick([50000, 10000]), frac = R.pick([0.1, 0.2, 0.3]), k = R.ri(3, 6);
    return { q: `${f(N, 0)} Tor users; at each of AnoniBob's posts an (independent) ${f(100 * frac, 0)}% of them are online. Expected number of innocent users online at all ${k} posts?`, ans: (N - 1) * Math.pow(frac, k),
      sol: `Each innocent user survives every intersection with probability ${frac}<sup>${k}</sup>: (${f(N, 0)} − 1) × ${frac}<sup>${k}</sup> = <b>${f((N - 1) * Math.pow(frac, k), 3)}</b>. A handful of posts collapses the anonymity set.` };
  });
  add('hidden', 'anon', 'open', 'Tor hidden services', () => ({ q: 'Explain how a Tor hidden service lets a client reach a server without either learning the other\'s IP.',
    sol: 'The server picks introduction points, builds circuits to them, and registers its .onion name with them in the directory. The client looks it up, chooses a rendezvous point, builds a circuit to it, and sends its address to the server through an introduction point (over Tor). The server builds a circuit to the rendezvous point; traffic flows over the two joined circuits. Introduction and rendezvous points see neither IP; the directory never sees the server\'s IP.' }));
  add('tor-nongoal', 'anon', 'mcq', 'Tor non-goals', () => mcq('Which of these does Tor explicitly NOT protect against?',
    'An adversary who watches both the entry and the exit of a circuit', ['A website learning the client\'s IP', 'A single malicious middle relay', 'An ISP reading the destination of a packet'],
    'End-to-end traffic correlation (timing/size) is a non-goal, as are hiding that you use Tor and malicious relays in general.'));

  // ================= BLOCKCHAIN (L17) =================
  add('partition', 'blockchain', 'num', 'Outmining partitions', R => {
    const k = R.pick([2, 3, 4]);
    return { q: `The honest mining power is split into ${k} equal, isolated partitions. What share (%) of total mining power must an attacker exceed to outmine every partition?`, ans: 100 / (k + 1), unit: '%',
      sol: `Each partition gets (100 − a)/${k}%. Need a &gt; (100 − a)/${k} → a &gt; 100/${k + 1} = <b>${f(100 / (k + 1), 3)}%</b>. Partitioning lowers the 51% bar.` };
  });
  add('btc-conn', 'blockchain', 'mcq', 'Bitcoin connections', () => mcq('How many outgoing and incoming connections does a default Bitcoin node keep?',
    '8 outgoing, up to 117 incoming', ['117 outgoing, 8 incoming', '8 outgoing, 8 incoming', '125 outgoing, none incoming'],
    'Outgoing peers are picked from addrman (New/Tried tables); the Eclipse attacker fills the 117 incoming slots after a restart.'));
  add('eclipse-vs-erebus', 'blockchain', 'mcq', 'Why Erebus is stealthy', () => mcq('Why is the Erebus attack hard to detect compared with BGP hijacking of Bitcoin?',
    'It needs no BGP announcement: it uses shadow IPs whose routes already cross the attacker\'s AS', ['It encrypts Bitcoin traffic', 'It only targets nodes behind NAT', 'It uses a botnet of 3,000 real hosts'],
    'Hijacks are public in BGP and noticed fast; Erebus just answers connections to legitimate-looking IPs and waits 5–6 weeks.'));
  add('eclipse-steps', 'blockchain', 'open', 'Eclipse attack', () => ({ q: 'Outline the Eclipse attack on a Bitcoin node and two countermeasures.',
    sol: 'With a botnet (~3,000 IPs): fill the Tried table by connecting to the victim, fill the New table with unsolicited ADDR messages (1,000 IPs each), wait for or force a restart, occupy all 117 incoming slots; the victim then chooses its 8 outgoing peers from attacker IPs. Exploits selection bias toward fresh timestamps, try-try-again and eviction bias. Countermeasures: random eviction, test-before-evict, feeler connections, larger tables, no direct insertion into Tried.' }));
  add('erebus-time', 'blockchain', 'num', 'Erebus trickle-down', R => {
    const t = R.pick([4000, 8000, 12000]);
    return { q: `Feeler connections move about one IP from New to Tried every 2 minutes. How many days for ${f(t, 0)} such moves?`, ans: t * 2 / 60 / 24, unit: 'days',
      sol: `720 moves/day → ${f(t, 0)}/720 = <b>${f(t / 720, 3)} days</b>. Erebus needs weeks because of this slow trickle.` };
  });

  // ================= WIRELESS (L18) =================
  add('wep-iv', 'wireless', 'num', 'WEP IV wrap time', R => {
    const s = R.pick([500, 1000, 1500]), r = R.pick([2, 5, 11, 54]);
    const t = Math.pow(2, 24) * s * 8 / (r * 1e6) / 3600;
    return { q: `WEP, 24-bit IV incremented per packet. ${s}-byte packets at ${r} Mbit/s. After how many hours does the IV wrap around?`, ans: t, unit: 'h',
      sol: `${r}·10<sup>6</sup>/(8·${s}) = ${f(r * 1e6 / (8 * s), 4)} packets/s. 2<sup>24</sup> = 16,777,216 IVs → ${f(Math.pow(2, 24) / (r * 1e6 / (8 * s)), 4)} s = <b>${f(t, 3)} h</b>.` };
  });
  add('wep-bday', 'wireless', 'num', 'Random IV repeat', () => ({ q: 'WEP with random 24-bit IVs: after roughly how many packets is there a 50% chance that some IV has repeated?', ans: 1.1774 * Math.sqrt(Math.pow(2, 24)), tol: 0.15,
    sol: 'Birthday bound ≈ 1.17·√(2<sup>24</sup>) = 1.17·4096 ≈ <b>4,823</b> packets (the slides: "within 5000 packets").' }));
  add('crc', 'wireless', 'mcq', 'WEP integrity flaw', () => mcq('Why can an attacker modify a WEP frame so that the integrity check still passes, without the key?',
    'CRC-32 is linear and keyless: XOR (Δ, CRC(Δ)) into the ciphertext', ['RC4 is a block cipher', 'The CRC is sent in plaintext', 'The IV authenticates the frame'],
    'c(M ⊕ Δ) = c(M) ⊕ c(Δ) and the keystream XOR commutes, so the receiver decrypts M ⊕ Δ with a matching CRC. A keyed MAC (as in WPA/WPA2) prevents this.'));
  add('knob', 'wireless', 'num', 'KNOB brute force', R => {
    const b = R.pick([1, 2, 3]);
    return { q: `KNOB forces a Bluetooth encryption key of ${b} byte${b > 1 ? 's' : ''}. How many keys must the attacker try in the worst case?`, ans: Math.pow(2, 8 * b), tol: 0, abs: 0.5,
      sol: `2<sup>${8 * b}</sup> = <b>${f(Math.pow(2, 8 * b), 0)}</b>. The fix requires at least 7 bytes (2<sup>56</sup>).` };
  });
  add('krack', 'wireless', 'mcq', 'KRACK', () => mcq('What does KRACK make a WPA2 client do?',
    'Reinstall a key already in use, resetting its nonce/packet counter', ['Downgrade to WEP', 'Reveal the Wi-Fi password', 'Accept a forged certificate'],
    'Replaying handshake message 3 causes reinstallation; nonce reuse means keystream reuse, so the attacker can decrypt and inject. A specification flaw, like KNOB.'));
  add('wpa-diff', 'wireless', 'mcq', 'WPA2 vs WEP', () => mcq('Which change did WPA2 make relative to WEP/WPA?',
    'AES (CCMP) instead of RC4', ['A 24-bit IV', 'CRC-32 for integrity', 'Shared-key authentication only'],
    'WPA2 = IEEE 802.11i: AES with CCMP (CTR mode + CBC-MAC MIC over header and payload).'));
  add('mac-filter', 'wireless', 'open', 'MAC filtering', () => ({ q: 'Why is MAC address filtering a weak access control for Wi-Fi?',
    sol: 'MAC addresses are sent unencrypted in every frame, so an attacker sniffs an allowed address and spoofs it. It also scales badly, is awkward for temporary access, and exposes device identities (privacy).' }));

  // ================= GUEST =================
  add('suci', 'guest', 'mcq', '5G identity privacy', () => mcq('How does 5G stop IMSI catchers from reading the permanent identity?',
    'The SUPI is sent encrypted with the home network\'s public key (SUCI)', ['5G has no permanent identity', 'The base station signs all paging messages', 'The UE refuses to connect to unknown towers'],
    'SUCI conceals the SUPI; gaps remain (non-standalone deployments, null scheme, downgrades).'));
  add('5g-scen', 'guest', 'mcq', '5G scenario', R => {
    const [d, a] = R.pick([['remote surgery needing ~1 ms latency', 'URLLC'], ['a million sensors per km²', 'mMTC'], ['8K video streaming on phones', 'eMBB']]);
    return mcq(`Which 5G scenario fits ${d}?`, a, ['eMBB', 'URLLC', 'mMTC', 'GTP-U'].filter(x => x !== a).slice(0, 3), `<b>${a}</b>. eMBB = broadband, URLLC = ultra-reliable low latency, mMTC = massive machine-type communications.`);
  });
  add('hp-level', 'guest', 'mcq', 'Honeypot interaction', () => mcq('Which is a property of a high-interaction honeypot compared with a low-interaction one?',
    'Richer evidence (commands, malware) but stronger containment needed', ['Cheaper and safer', 'Emulates only service banners', 'Cannot be compromised'],
    'High interaction = real systems the attacker can use, so more realism and evidence at higher cost and risk.'));
  add('invariant', 'guest', 'mcq', 'CPS invariant', () => mcq('Pump P101 is On. Which reading of the downstream flow meter FIT201 should raise an alert?',
    'No flow', ['Flow', 'Either, randomly', 'Neither: pumps don\'t affect flow'],
    'Expected: (On, Flow) and (Off, No flow). Prohibited pair (On, No flow) → alert.'));
  add('dad-aicrit', 'guest', 'mcq', 'Design vs data-centric', () => mcq('AICrit (data-centric) raises an alert when…',
    'the residue between actual and predicted sensor values leaves its control limits', ['a design invariant is violated', 'a honeypot is contacted', 'a PLC firmware hash changes'],
    'AICrit learns spatio-temporal dependencies, predicts x̂(t), and checks e(t) = x(t) − x̂(t) against UCL/LCL. DAD uses invariants.'));

  // ================= EXTRAS =================
  add('scan', 'extras', 'mcq', 'SYN scan responses', () => mcq('In a SYN scan, the target answers SYN+ACK. What state is the port and what does the scanner send next?',
    'Open; the scanner sends RST (never completes the handshake)', ['Closed; nothing', 'Filtered; SYN again', 'Open; ACK to complete the handshake'],
    'Half-open scan: RST = closed, SYN+ACK = open, no answer = filtered.'), { extra: 1 });
  add('httponly', 'extras', 'mcq', 'HttpOnly', () => mcq('What does the HttpOnly cookie flag prevent?',
    'JavaScript (including XSS payloads) reading the cookie', ['Sending the cookie over HTTP', 'Cross-site requests carrying the cookie', 'The cookie being stored on disk'],
    'Secure = HTTPS only; SameSite controls cross-site sending; HttpOnly hides it from document.cookie.'), { extra: 1 });

  window.CIOT_QUESTIONS = Q;
})();
