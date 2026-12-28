/* DEMO ONLY: stands in for the owner's phone. The key is made in this browser and forgotten on reload.
   A real approver keeps the key in the phone's security chip and asks for a passkey. */
class DemoPhone {
  skew = 0; log = []; grant = null; seen = new Set(); #prev = '0'.repeat(64); #keys; #line = Promise.resolve();
  /* ask(question) -> true or false, from the person */
  constructor(ask) { this.ask = ask; }
  async start() {
    this.#keys = await crypto.subtle.generateKey(PWX.ALG, false, ['sign', 'verify']);
    this.publicKey = await crypto.subtle.exportKey('spki', this.#keys.publicKey);
    this.id = await PWX.keyId(this.publicKey);
    return this;
  }
  now() { return Date.now() + this.skew; }

  async #write(fields) {
    const body = { v: 1, alg: 'ecdsa-p256-sha256', key: this.id, seq: this.log.length + 1, prev: this.#prev, time: new Date(this.now()).toISOString(), product: 'budget', ...fields };
    const line = await PWX.signLine(body, this.#keys.privateKey);
    this.#prev = await PWX.sha256(line);
    this.log.push(line);
    this.onlog?.(line, body);
    return line;
  }

  /* One request at a time, so two can't both spend the same money. */
  handle(text) { return this.#line = this.#line.catch(() => {}).then(() => this.#decide(text)); }

  async #decide(text) {
    const q = JSON.parse(text), amt = PWX.money(q.amount);
    const base = { agent: q.agent, action: { kind: 'spend', target: q.target }, amount: q.amount, currency: q.currency, request_digest: await PWX.sha256(text), origin: q.origin };
    const answer = { ...base, action: { kind: 'approval', target: q.target } };
    const no = (rule, note) => this.#write({ ...base, rule, decision: 'deny', note });
    if (this.seen.has(q.id)) return no('replay', 'this request was already used');
    this.seen.add(q.id);
    if (amt <= 0n) return no('bad-amount', 'the amount must be more than zero');

    /* Once approved, only the approved limits count. Limits sent by the page are ignored. */
    const g = this.grant, lim = g || q.limits;
    if (g) {
      if (g.agent !== q.agent || g.origin !== q.origin) return no('not-listed', 'this permission belongs to another agent or site');
      if (g.revoked) return no('revoked', 'the owner took this permission back');
      if (this.now() >= g.expires) return no('expired', 'the hour is over');
    }
    const currency = g ? g.currency : q.currency;
    if (q.currency !== currency) return no('not-listed', 'wrong currency');
    if (!lim.payees.includes(q.target)) return no('not-listed', q.target + ' is not on the approved list');
    const left = PWX.money(lim.total) - (g ? g.spent : 0n);
    if (amt > left) return no('spend.total', 'this would go over the ' + lim.total + ' limit');
    if (g) { g.spent += amt; return this.#write({ ...base, rule: 'spend.total', decision: 'allow', note: 'inside the approved limits' }); }

    if (!Number.isInteger(lim.minutes) || lim.minutes < 1 || lim.minutes > 1440) return no('bad-limits', 'the time limit is not valid');
    await this.#write({ ...base, rule: 'no-grant', decision: 'ask', limits: lim });
    const ref = this.log.length, yes = await this.ask(q);
    if (!yes) return this.#write({ ...answer, rule: 'owner', decision: 'denied', ref, note: 'the owner said no' });
    const expires = this.now() + lim.minutes * 60000;
    this.grant = { agent: q.agent, origin: q.origin, currency, payees: [...lim.payees], total: lim.total, spent: amt, expires };
    return this.#write({ ...answer, rule: 'owner', decision: 'approved', ref, limits: { ...lim, expires: new Date(expires).toISOString() }, note: 'the owner said yes' });
  }

  revoke() {
    return this.#line = this.#line.catch(() => {}).then(() => {
      if (!this.grant || this.grant.revoked) return;
      this.grant.revoked = true;
      return this.#write({ agent: this.grant.agent, action: { kind: 'revoke', target: this.grant.agent }, rule: 'owner', decision: 'outcome', note: 'the owner took the permission back' });
    });
  }
}
globalThis.DemoPhone = DemoPhone;
