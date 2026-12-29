/* <pwx-allow> draft 0. No dependencies.
   Wraps a form. A submit becomes a request to the owner's approver (their phone).
   The form's action goes ahead only with a signed receipt for exactly that request. */
{
  const enc = new TextEncoder();
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
  const sha256 = async v => hex(await crypto.subtle.digest('SHA-256', typeof v === 'string' ? enc.encode(v) : v));
  const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64u = s => {
    if (typeof s !== 'string' || !/^[A-Za-z0-9_-]+$/.test(s)) throw Error('signature is not base64url');
    const bytes = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    if (b64u(bytes) !== s) throw Error('signature is not base64url');
    return bytes;
  };

  /* Money is whole millionths in a BigInt, never a float. */
  const money = s => {
    if (typeof s !== 'string' || !/^(0|[1-9]\d{0,8})(\.\d{1,6})?$/.test(s)) throw Error('not a valid amount');
    const [a, b = ''] = s.split('.');
    return BigInt(a) * 1000000n + BigInt(b.padEnd(6, '0'));
  };

  /* WebCrypto uses r||s; the receipt format uses DER. */
  const toDer = raw => {
    const int = b => { let i = 0; while (i < b.length - 1 && !b[i]) i++; b = [...b.slice(i)]; if (b[0] & 128) b.unshift(0); return [2, b.length, ...b]; };
    const r = new Uint8Array(raw), body = [...int(r.slice(0, 32)), ...int(r.slice(32))];
    return Uint8Array.from([48, body.length, ...body]);
  };
  const fromDer = d => {
    const bad = () => { throw Error('signature is not valid DER'); };
    if (d[0] !== 48 || d[1] !== d.length - 2) bad();
    const out = new Uint8Array(64); let p = 2;
    for (const end of [32, 64]) {
      const n = d[p + 1], v = d.slice(p + 2, p + 2 + n);
      if (d[p] !== 2 || !n || v.length !== n || v[0] & 128 || (n > 1 && !v[0] && !(v[1] & 128))) bad();
      const t = v[0] ? v : v.slice(1);
      if (t.length > 32) bad();
      out.set(t, end - t.length); p += 2 + n;
    }
    if (p !== d.length) bad();
    return out;
  };

  const ALG = { name: 'ECDSA', namedCurve: 'P-256' }, SIGN = { name: 'ECDSA', hash: 'SHA-256' };
  const keyId = async spki => (await sha256(spki)).slice(0, 32);

  const signLine = async (body, privateKey) => {
    const text = JSON.stringify(body);
    return JSON.stringify({ body: text, sig: b64u(toDer(await crypto.subtle.sign(SIGN, privateKey, enc.encode(text)))) });
  };

  /* Returns the receipt body, or throws with the reason. */
  const verifyLine = async (line, spki) => {
    let l, body;
    try { l = JSON.parse(line); } catch { throw Error('not a receipt'); }
    if (!l || Object.keys(l).sort().join() !== 'body,sig' || typeof l.body !== 'string') throw Error('not a receipt');
    try { body = JSON.parse(l.body); } catch { throw Error('receipt text is damaged'); }
    if (!body || body.v !== 1) throw Error('unknown receipt version');
    if (body.alg !== 'ecdsa-p256-sha256') throw Error('unknown signature type');
    if (body.key !== await keyId(spki)) throw Error('signed by a different key');
    const key = await crypto.subtle.importKey('spki', spki, ALG, false, ['verify']);
    if (!await crypto.subtle.verify(SIGN, key, fromDer(unb64u(l.sig)), enc.encode(l.body))) throw Error('signature does not match the text');
    return body;
  };

  /* Checks a whole log: every signature, the numbering and the chain. */
  const verifyLog = async (text, spki) => {
    const lines = text.split('\n'), torn = lines.pop() !== '';
    let prev = '0'.repeat(64), n = 0;
    for (const line of lines) {
      try {
        const b = await verifyLine(line, spki);
        if (b.seq !== n + 1) throw Error('a receipt is missing or out of order');
        if (b.prev !== prev) throw Error('the chain is broken');
      } catch (e) { return { ok: false, line: n + 1, why: e.message }; }
      prev = await sha256(line); n++;
    }
    return { ok: true, count: n, head: prev, torn };
  };

  /* Does this receipt permit exactly this request? */
  const permits = async (line, requestText, spki) => {
    const b = await verifyLine(line, spki), q = JSON.parse(requestText);
    if (b.request_digest !== await sha256(requestText)) throw Error('receipt is for a different request');
    if (b.action?.target !== q.target || b.amount !== q.amount || b.currency !== q.currency) throw Error('receipt is for a different payment');
    if (b.agent !== q.agent) throw Error('receipt is for a different agent');
    const said = b.action.kind + ' ' + b.decision;
    return { ok: said === 'spend allow' || said === 'approval approved', body: b };
  };

  globalThis.PWX = { sha256, keyId, money, signLine, verifyLine, verifyLog, permits, ALG };

  if (globalThis.customElements && !customElements.get('pwx-allow')) customElements.define('pwx-allow', class extends HTMLElement {
    /* Set by pairing: approver(requestText) -> receipt line; approverKey: the pinned public key (SPKI). */
    approver = null;
    approverKey = null;
    #busy = false;

    connectedCallback() {
      if (this.shadowRoot) return;
      this.attachShadow({ mode: 'open' }).innerHTML =
        '<style>:host{display:block}p{margin:12px 0 0;padding:10px 12px;font-weight:600;border:2px solid currentColor}p:empty{display:none}</style><slot></slot><p part="status" role="status"></p>';
      this.addEventListener('submit', e => {
        e.preventDefault();
        const work = this.#ask(e.target);
        /* A browser agent calling the form as a WebMCP tool gets the result back. */
        if (e.agentInvoked && e.respondWith) e.respondWith(work);
      });
    }

    #say(state, text) { this.setAttribute('state', state); this.shadowRoot.querySelector('p').textContent = text; }

    async #ask(form) {
      if (this.#busy) return { allowed: false, why: 'already asking' };
      this.#busy = true;
      try {
        const f = new FormData(form), at = n => this.getAttribute(n) || '';
        const amount = String(f.get('amount') ?? '').trim();
        money(amount); money(at('total'));
        const text = JSON.stringify({
          pwx: 'allow/0', id: crypto.randomUUID(), origin: location.origin, agent: at('agent'),
          kind: 'spend', target: String(f.get('payee') ?? '').trim(), amount, currency: at('currency'),
          limits: { payees: at('payees').split(/\s+/).filter(Boolean), total: at('total'), minutes: Number(at('minutes')) },
        });
        if (!this.approver || !this.approverKey) throw Error('no phone is paired');
        this.lastRequest = text;
        this.#say('asking', 'Asking the owner’s phone…');
        const receipt = await this.approver(text);
        const { ok, body } = await permits(receipt, text, this.approverKey);
        this.#say(ok ? 'allowed' : 'refused', ok ? 'Allowed. Receipt ' + body.seq + ' checked.' : 'Refused by the phone: ' + body.note);
        this.dispatchEvent(new CustomEvent(ok ? 'pwx-allowed' : 'pwx-refused', { bubbles: true, detail: { receipt, body } }));
        return { allowed: ok, receipt };
      } catch (e) {
        /* Anything unexpected means no. */
        this.#say('refused', 'Not allowed: ' + e.message + '.');
        this.dispatchEvent(new CustomEvent('pwx-refused', { bubbles: true, detail: { why: e.message } }));
        return { allowed: false, why: e.message };
      } finally { this.#busy = false; }
    }
  });
}
