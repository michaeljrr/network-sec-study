/* Past papers page: filters, answer checking, reveal answer + explanation */
(function () {
  const { $, h, store } = CIOT;
  const { sources, items } = window.NSEC_PAST;
  const L = 'ABCDEFGH';
  const KIND = { single: 'Single answer', multi: 'Select all that apply', open: 'Written' };
  const saved = store.get('past', {});
  let sel = new Set(store.get('pastSel', sources.map(s => s.id)));
  const id = q => q.src + ':' + q.n;

  function drawFilters() {
    const box = $('#pp-src'); box.innerHTML = '';
    sources.forEach(s => {
      const n = items.filter(q => q.src === s.id).length;
      const b = h('button', { class: 'toggle' + (sel.has(s.id) ? ' on' : ''), 'aria-pressed': sel.has(s.id) }, s.label, h('span', { class: 'n' }, n));
      b.onclick = () => { sel.has(s.id) ? sel.delete(s.id) : sel.add(s.id); store.set('pastSel', [...sel]); drawFilters(); draw(); };
      box.append(b);
    });
  }
  $('#pp-all').onclick = () => { sel = new Set(sources.map(s => s.id)); store.set('pastSel', [...sel]); drawFilters(); draw(); };
  $('#pp-none').onclick = () => { sel = new Set(); store.set('pastSel', []); drawFilters(); draw(); };
  $('#pp-kind').onchange = draw;
  $('#pp-reveal').onchange = () => document.querySelectorAll('.pp-card').forEach(c => c._reveal($('#pp-reveal').checked));

  function card(q) {
    const choice = q.kind !== 'open';
    const picked = new Set();
    const head = h('div', { class: 'q-head' }, h('span', { class: 'tag' }, sources.find(s => s.id === q.src).label + ' · ' + q.n),
      h('span', { class: 'tag kind' }, KIND[q.kind] + (q.pts ? ` · ${q.pts} pt` : '')),
      saved[id(q)] != null ? h('span', { class: 'pp-score' }, saved[id(q)] ? '✓ got it last time' : '✗ missed last time') : null);
    const body = h('div', { class: 'q-body' });
    const text = h('div', { class: 'q-text' }); text.innerHTML = q.q; body.append(text);
    if (q.img) body.append(h('img', { class: 'pp-fig', src: q.img, alt: q.imgAlt || '', loading: 'lazy' }));
    let btns = [];
    if (choice) {
      const list = h('div', { class: 'q-choices' });
      btns = q.opts.map((o, i) => {
        const b = h('button', { class: 'q-choice', type: 'button' }, h('span', { class: 'key' }, L[i]), h('span', null));
        b.lastChild.innerHTML = o;
        b.onclick = () => {
          if (b.disabled) return;
          if (q.kind === 'single') { picked.clear(); picked.add(i); check(); }
          else { picked.has(i) ? picked.delete(i) : picked.add(i); b.classList.toggle('picked', picked.has(i)); }
        };
        list.append(b); return b;
      });
      body.append(list);
    }
    const fb = h('div');
    const ans = h('div', { class: 'solution pp-ans', hidden: true });
    const right = choice ? q.ans.map(i => L[i]).join(', ') : '';
    ans.innerHTML =
      (choice ? `<div class="row"><span class="label">Answer</span><b>${right}</b>${q.ans.length === 1 ? ': ' + q.opts[q.ans[0]] : ''}</div>` : '') +
      (q.official ? `<div class="row"><span class="label">Official answer</span>${q.official}</div>` : '') +
      `<div class="row"><span class="label">Explanation${q.src === 'lab' ? ' (no official answer)' : ''}</span>${q.expl}</div>` +
      (q.note ? `<div class="row"><span class="label">Note</span>${q.note}</div>` : '');
    const actions = h('div', { class: 'pp-actions' });
    let checkBtn = null;
    if (q.kind === 'multi') { checkBtn = h('button', { class: 'btn', type: 'button' }, 'Check'); checkBtn.onclick = check; actions.append(checkBtn); }
    const show = h('button', { class: 'btn secondary', type: 'button' }, q.kind === 'open' ? 'Show answer' : 'Show answer & explanation');
    show.onclick = () => reveal(ans.hidden);
    actions.append(show);
    body.append(actions, fb, ans);

    function check() {
      if (!picked.size) { fb.className = 'q-feedback info'; fb.textContent = 'Pick at least one option.'; return; }
      const ok = picked.size === q.ans.length && q.ans.every(i => picked.has(i));
      btns.forEach((b, i) => {
        b.disabled = true; b.classList.remove('picked');
        if (q.ans.includes(i)) b.classList.add(picked.has(i) ? 'correct' : 'missed', 'correct');
        else if (picked.has(i)) b.classList.add('wrong');
      });
      if (checkBtn) checkBtn.disabled = true;
      fb.className = 'q-feedback ' + (ok ? 'good' : 'bad');
      fb.innerHTML = ok ? '<b>Correct.</b>' : `<b>Not quite.</b> Answer: ${right}.`;
      saved[id(q)] = ok; store.set('past', saved);
      reveal(true);
    }
    function reveal(on) { ans.hidden = !on; show.textContent = on ? 'Hide answer' : (q.kind === 'open' ? 'Show answer' : 'Show answer & explanation'); }
    const el = h('div', { class: 'q-card pp-card' }, head, body);
    el._reveal = reveal;
    if ($('#pp-reveal').checked) reveal(true);
    return el;
  }

  function draw() {
    const k = $('#pp-kind').value, out = $('#pp-body'); out.innerHTML = '';
    sources.filter(s => sel.has(s.id)).forEach(s => {
      const qs = items.filter(q => q.src === s.id && (!k || (k === 'open' ? q.kind === 'open' : q.kind !== 'open')));
      if (!qs.length) return;
      out.append(h('h2', { id: 'src-' + s.id }, s.label), h('p', { class: 'pp-src-note' }, s.note));
      const list = h('div', { class: 'pp-list' }); qs.forEach(q => list.append(card(q))); out.append(list);
    });
    if (!out.children.length) out.append(h('p', { class: 'muted' }, 'Nothing selected.'));
    if (CIOT.typeset) CIOT.typeset(out);
    const toc = document.querySelector('.toc');
    if (toc) {
      toc.innerHTML = '';
      const hs = out.querySelectorAll('h2');
      if (hs.length) { toc.append(h('h4', null, 'On this page')); hs.forEach(x => toc.append(h('a', { href: '#' + x.id }, x.textContent))); }
    }
  }
  drawFilters(); draw();
})();
