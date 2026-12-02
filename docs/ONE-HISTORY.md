# One history for everyone, without depending on a witness service

**Status: decided by Altru on 2026-12-02. Steps 1 (0.5.6) and 2 (0.5.7) are built; 3 and 4 are next.**

## The problem

A log operator (ALTRU, or whoever takes over ALTRU's machines) could keep two versions of the
public log. One goes to most devices; the other, given only to chosen devices, leaves out a
revocation or a stolen-key recovery. Both are validly signed. This is a **split view**.

**FreeTSA and OpenTimestamps don't stop it.** They prove *when* a checkpoint existed, not that
it's the only one: a stamping service stamps any hash it's sent, so both versions could carry
valid stamps.

**Independent witnesses stop it** by refusing to co-sign anything that doesn't extend what they
saw. But today the only witness is ALTRU's own. Independent witnesses would have to come from
people or services outside ALTRU, and those can go down or disappear.

## The decision

PWX won't depend on any outside witness service. One history is kept by four layers. Each layer
works without the others, and none needs anyone's goodwill:

1. **Devices remember** (built, 0.5.6). The release status list carries the whole log. Each
   loader rebuilds the tree, checks it against the witnessed checkpoint, keeps the root, and
   refuses any later list that doesn't extend it. A device that has seen a revocation or a
   recovery can never be shown a history without it.
2. **A public mirror** (built, 0.5.7: `github.com/altrudev/pwx-log-mirror`, `tests/mirror_test.py`). Each deploy also pushes the status list to a public Git
   repository. GitHub serves one copy to everyone, so showing one person a different version
   is very hard. The loader fetches the list from both the host and the mirror and checks that
   the shorter one is a prefix of the longer. If they disagree, it refuses the new list and
   warns loudly. If either is down, the other still works, so availability improves too.
3. **Bitcoin as the public record** (after the mirror). Every checkpoint is already stamped by
   FreeTSA and anchored in Bitcoin through OpenTimestamps (0.5.3, 0.5.4). Two things are added:
   - The loader checks the checkpoint it holds against the anchored chain once the anchor
     confirms.
   - A fork monitor flags any two anchored checkpoints of the log that aren't consistent.

   A fork then leaves permanent public proof that nobody, ALTRU included, can take back.
4. **Witnesses as extras** (whenever). ALTRU's witness stays. If the public witness network
   accepts PWX (Altru emails `participate@lists.witness-network.org`), its witnesses add more.
   The loader needs **any one** co-signature, so a witness going down or away stops nothing.

## What a witness being down means

Nothing for people using apps. Apps open from the device, checked against the last list it
holds, online or offline. Only new log entries (releases, revocations, key events) wait until
a witness co-signs.

## The trade-off, stated plainly

Witnesses *prevent* a split view; layers 2 and 3 *detect* one, and leave proof:
- The mirror catches a fork at the next refresh.
- Bitcoin catches one within hours, once a block confirms.
- In the meantime, one targeted device could be shown the wrong version.

Everything in PWX is checked again at every launch, and a device that sees a fork stops trusting
new lists. So the window is short, and its use can't be denied afterwards.

## Limits

- ALTRU pushes the mirror's content; what GitHub adds is one public copy for everyone, with a
  public history. A second mirror on another host (Codeberg, say) would make it harder still.
- Fetching the mirror tells GitHub a device's IP address once a day. It never says which apps
  are on the device: the list is the same for everyone.
- The loader page's network policy gains one read-only host, `raw.githubusercontent.com`.
