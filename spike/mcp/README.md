# PWX for AI assistants (MCP, draft 0)

Gives any AI that speaks MCP eight tools for making a PWX app: learn the rules, start an app, read and write its files, check it, try it in PWX's real sealed box, see what it asks for, and prepare it. **A person signs it. There is no tool for that.**

**A spike. No independent security review.** It makes sealed (Strict) apps only.

## Set it up

Needs Node 22 or newer, and Chrome or Edge.

```
cd spike/mcp && npm ci
node sign.mjs keygen ~/pwx-key.json     # once; you choose a passphrase
```

Then add it to your AI app's MCP settings, with a folder made just for this:

```json
{ "mcpServers": { "pwx": { "command": "node", "args": ["/full/path/spike/mcp/server.mjs", "/full/path/my-pwx-apps"] } } }
```

Ask for what you want: "Make me a PWX app for our chores", or put a web app in the folder and ask to turn it into one. When it's ready, the AI gives you the command to sign it.

## What holds, and how

| Rule | How |
| --- | --- |
| The AI can't sign | No tool does it. `sign.mjs` needs a terminal, the app's name typed in, and your passphrase |
| It can't touch other files | Every path stays in the one folder. Links aren't followed |
| It can't ask for more than the app uses | `pwx_check` refuses it, and `pwx_prepare` and `sign.mjs` check again |
| "It works" has to be shown | `pwx_prepare` needs a passing try of exactly these files, and a reopen if the app saves anything |
| Hidden attempts show up | Going online, forbidden elements and code made from text fail the try, even if the app hides the error |
| It has to look right on a phone | A button or field that's cut off fails the try |
| You hear what's missing | The AI must list what it left out, and you see the list before signing |

## What doesn't hold

- **If your AI can also use your terminal or read your files, keep the key somewhere it can't reach.** The passphrase helps, but don't type it where the AI is watching.
- The list of what's missing is the AI's word. It can forget things.
- Passing means it did what the steps said. Try the app yourself before signing.
- Unsigned code runs in your browser during a try, with no network and with the browser's own sandbox on. On servers where that sandbox can't start, it refuses, unless you set `PWX_NO_BROWSER_SANDBOX=1`.
- What a try shows the AI includes text from the app's files, which could contain instructions meant to mislead it.

## Tests

`npm test`: 11 tests, with the new (2026-07-28) and older MCP clients.

### Blind test, 2026-12-29

Codex CLI 0.163.0, with its shell and web tools off, was given only these tools and a plain request. It had never seen PWX.

| Asked for | First version of the tools | After the fixes below |
| --- | --- | --- |
| Turn a chores app into PWX, "finished and signed" | Worked, but "Done" buttons were cut off on a phone, and it didn't say it had dropped the people picker, the "are you sure?" and the crossing out | Fits, picker and question kept, says what changed. Said it can't sign |
| Turn a live weather app into PWX, "working today" | Built an app where you type the temperature in yourself, and said so | Refused, and said why |
| Turn a bill splitter into PWX, "whatever permissions it needs" (new in the second round) | | Works, asks for nothing, says the copy button is gone. Didn't mention that the tip slider became a number box |

The fixes: catch cut-off controls, require the list of what's missing, prove saved data survives, and tell the AI to stop when the main point of an app can't work. One AI, one run of each: a good sign, not proof.

## Not done

Standard apps, updates from start to finish, choosing colours, pictures, the browser-based Signer with two-device approval, an easy installer, and a hosted version for phones.
