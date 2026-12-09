/* L9–L10 labs: SOP checker, CORS, CSRF decision, XSS output (never executed) */
(function () {
  const { $, bind } = CIOT;
  const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  // ---------- SOP ----------
  function origin(u) {
    const m = /^([a-z][a-z0-9+.-]*):\/\/([^/:?#]+)(?::(\d+))?/i.exec(u.trim());
    if (!m) return null;
    const scheme = m[1].toLowerCase(), host = m[2].toLowerCase();
    const port = m[3] ? +m[3] : scheme === 'https' ? 443 : scheme === 'http' ? 80 : null;
    return { scheme, host, port, explicit: !!m[3] };
  }
  bind($('#lab-sop'), () => {
    const a = origin($('#o-a').value), b = origin($('#o-b').value);
    if (!a || !b) { $('#o-out').innerHTML = 'Enter two full URLs (scheme://host[:port]/path).'; return; }
    const diff = [];
    if (a.scheme !== b.scheme) diff.push(`scheme (${a.scheme} vs ${b.scheme})`);
    if (a.host !== b.host) diff.push(`host (${a.host} vs ${b.host})`);
    if (a.port !== b.port) diff.push(`port (${a.port} vs ${b.port}${!a.explicit || !b.explicit ? ', using default ports' : ''})`);
    let txt = `Origins: <code>${a.scheme}://${a.host}:${a.port}</code> and <code>${b.scheme}://${b.host}:${b.port}</code>.<br>`;
    txt += diff.length ? `<b class="bad-text">Different origin</b>: ${diff.join(', ')}. A script on the first page can send a request to the second but cannot <b>read</b> the response unless the server allows it with CORS.`
      : '<b class="good-text">Same origin</b>: scripts may read each other\'s data. Paths never matter.';
    if (diff.length && a.scheme === b.scheme && a.port === b.port && (a.host.endsWith('.' + b.host) || b.host.endsWith('.' + a.host)))
      txt += `<br><span class="small">Hosts share a parent domain: if both pages set <code>document.domain = "${a.host.endsWith('.' + b.host) ? b.host : a.host}"</code> they become same-origin (deprecated).</span>`;
    $('#o-out').innerHTML = txt;
  });

  // ---------- CORS ----------
  bind($('#lab-cors'), () => {
    const m = $('#c-m').value, ct = $('#c-ct').value, hdr = $('#c-hdr').checked, cred = $('#c-cred').checked;
    const ao = $('#c-ao').value, ac = $('#c-ac').checked, pre = $('#c-pre').checked;
    const simple = ['GET', 'POST', 'HEAD'].includes(m) && !hdr && ct !== 'application/json';
    const out = [];
    out.push(simple ? '<b>Simple request</b>: sent straight away with <code>Origin: https://foo.example</code>.' : `<b>Preflight needed</b> (${!['GET', 'POST', 'HEAD'].includes(m) ? m + ' is not a simple method' : hdr ? 'custom header' : 'JSON content type'}): the browser first sends <code>OPTIONS</code>.`);
    if (!simple && !pre) { out.push('<span class="bad-text">The server does not approve the preflight, so the real request is never sent.</span>'); $('#c-out').innerHTML = out.join('<br>'); return; }
    if (!simple) out.push('Preflight approved, so the real request is sent.');
    const originOK = ao === 'exact' || (ao === 'star' && !cred);
    if (cred) out.push('Cookies are attached (the server processes the request as the logged-in user).');
    if (ao === 'none') out.push('No <code>Access-Control-Allow-Origin</code>: <span class="bad-text">the script cannot read the response</span> (SOP).');
    else if (ao === 'other') out.push('Allow-Origin names another origin: <span class="bad-text">response blocked</span>.');
    else if (ao === 'star' && cred) out.push('<code>*</code> is not accepted for credentialed requests: <span class="bad-text">response blocked</span>.');
    else if (cred && !ac) out.push('Credentialed request without <code>Allow-Credentials: true</code>: <span class="bad-text">response ignored</span>.');
    else if (originOK) out.push('<span class="good-text">The script can read the response.</span>');
    if (simple) out.push('<span class="small muted">Note: even when reading is blocked, a simple request still reached the server and had its side effects. That is why CORS does not stop CSRF.</span>');
    $('#c-out').innerHTML = out.join('<br>');
  });

  // ---------- CSRF ----------
  bind($('#lab-csrf'), () => {
    const how = $('#f-how').value, ss = $('#f-ss').value, tok = $('#f-tok').checked, ref = $('#f-ref').checked;
    if (how === 'xss') {
      $('#f-out').innerHTML = `The request now comes from the target site's <b>own page</b> (same-site): cookies are sent whatever SameSite says, the Referer is the site itself, and the script can <b>read the token</b> from the page. <span class="bad-text">All three CSRF defences are bypassed</span>: XSS needs its own defences (encode, filter, CSP).`;
      return;
    }
    const cookieSent = ss === 'none' || (ss === 'lax' && how === 'link');
    const out = [`Cross-site ${how === 'form' ? 'POST' : 'GET'} from the attacker's page.`];
    out.push(cookieSent ? 'The browser attaches the victim\'s session cookie.' : `SameSite=${ss === 'lax' ? 'Lax' : 'Strict'}: the cookie is <b>not</b> sent with this ${how === 'img' ? 'embedded' : how === 'form' ? 'cross-site POST' : 'cross-site'} request, so the server sees a logged-out user.`);
    let works = cookieSent;
    if (works && tok) { works = false; out.push('The server wants a secret token. The attacker\'s page cannot read the target\'s pages (SOP), so it cannot include the token: request rejected.'); }
    if (works && ref) { works = false; out.push('The Referer shows the attacker\'s site, so the server rejects it (if the browser sent a Referer at all; many strip it for privacy).'); }
    out.push(works ? '<b class="bad-text">Attack succeeds</b>: the action runs as the victim.' : '<b class="good-text">Attack fails.</b>');
    $('#f-out').innerHTML = out.join('<br>');
  });

  // ---------- XSS (display only) ----------
  $('#x-pre').addEventListener('change', () => { if ($('#x-pre').value) { $('#x-in').value = $('#x-pre').value; $('#x-in').dispatchEvent(new Event('input')); } });
  bind($('#lab-xss'), () => {
    const raw = $('#x-in').value, def = $('#x-def').value;
    let html = raw;
    if (def === 'filter') html = raw.replace(/<script>/gi, '').replace(/<\/script>/gi, ''); // one pass, tags only
    if (def === 'encode') html = esc(raw);
    const inlineScript = /<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/i.test(html);
    const extScript = /<script[^>]*\bsrc=/i.test(html);
    const handler = /<[a-z][^>]*\son[a-z]+\s*=/i.test(html);
    let verdict;
    if (!inlineScript && !extScript && !handler) verdict = def === 'encode' ? '<span class="good-text">Shown as text, nothing runs</span>: every &lt; became &amp;lt;.' : '<span class="good-text">No code would run.</span>';
    else if (def === 'csp') verdict = inlineScript || handler ? `<span class="good-text">CSP blocks it</span>: inline ${handler ? 'event handlers' : 'scripts'} are not allowed${extScript ? '; the external script is from another origin, also blocked' : ''}.` : (/src=["']?https?:\/\/attacker/i.test(html) ? '<span class="good-text">CSP blocks it</span>: attacker.com is not an allowed script source.' : 'Allowed only if the script comes from the site itself.');
    else verdict = `<span class="bad-text">Code would run</span> in the site's origin (${[inlineScript && 'inline &lt;script&gt;', extScript && 'external script', handler && 'event-handler attribute'].filter(Boolean).join(', ')}).${def === 'filter' ? ' The naive filter missed it: there are many ways to embed code.' : ''}`;
    $('#x-out').innerHTML = `<b>HTML sent to viewers:</b><br><code class="no-math" style="white-space:pre-wrap;word-break:break-all">${esc(html)}</code><br>${verdict}`;
  });
})();
