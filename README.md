# Credential-blind agent guard

A `PreToolUse` hook that keeps a CLI coding agent **credential-blind**: able to do
infrastructure work, unable to read the secrets that work depends on.

The agent calls a wrapper that loads a secret into an environment variable and
prints nothing. The guard denies every other route to the same secret -- the
password-manager CLI, the vault CLI, the session files on disk, the stored
Windows credentials, and the trick of writing a blocked command into a script to
run on the next turn.

```
          agent proposes a tool call
                     |
              agent-guard.ps1          <-- this repo
                     |
       +-------------+--------------+
       |                            |
   deny / ask                     allow
   with a reason              call proceeds
```

## Read this before you trust it: it is not containment

**If the agent runs as your own user account, it can reach anything you can
reach.** This guard is a pattern matcher on proposed tool calls. It is a guard
against drift and accident, a tripwire, and a legible statement of intent. It is
**not** a security boundary, and a determined or sufficiently inventive agent can
work around a pattern match.

Treat it as a seatbelt, not a sandbox. If you need a real boundary, run the agent
as a separate least-privilege account, or in a container or VM that simply has no
path to the credentials. This guard is what you use *in addition*, and it is
genuinely useful there -- most of what goes wrong with an agent is not an attack,
it is an agent cheerfully doing the obvious wrong thing at speed.

That honesty is the point. A guard whose limits are documented can be reasoned
about. One advertised as containment will be trusted past its actual strength.

## What it does

* **Denies** reads of credential files and secret-tooling internals.
* **Denies** the password-manager and vault CLIs, share mounting, stored-credential
  reads, persistence installation (`schtasks`, `nssm`, `New-Service`), self-granting
  of new tools, and permission-escalation flags.
* **Denies** the agent editing *its own* configuration, hooks, or rule files -- but
  **allows reading them**, because an agent that cannot read its own contract
  cannot follow it.
* **Inspects file content** only when the file being written is itself executable,
  so a blocked command cannot be parked in a script and run later.
* **Fails to `ask`** -- a human prompt -- never silently to `allow`.
* Optionally keeps a **key-only audit log**: tool name, argument *key names*, and
  the decision. Never values, so the log itself cannot leak a secret.

## Install

1. Copy `agent-guard.ps1` somewhere stable, e.g. `~/.agent-guard/`.
2. **Edit the `RULES` block at the top.** The shipped patterns are examples --
   replace them with the filenames, script names and CLIs *your* environment uses.
   A guard matching names you do not have protects nothing.
3. Wire it as a `PreToolUse` hook with a `*` matcher. See
   [`examples/hooks.json`](examples/hooks.json).
4. Verify it actually fires before you rely on it. Propose a call you expect to be
   denied and confirm you see the denial.

**Hook configuration is per-agent and the file is often not where you would
guess.** On the Gemini/Antigravity CLI, for instance, hooks are read from
`~/.gemini/config/hooks.json` and are **not** loaded from the CLI's own
`settings.json`, which is a silent failure if you put them there.

## Three bugs worth knowing about

These are the non-obvious parts. Each was a real failure, not a hypothetical.

**1. Matching the whole argument blob blocks ordinary writing.** The first version
matched every rule against the serialised arguments. The agent then tried to write
a notes file that *mentioned* a protected filename, and was denied -- breaking the
very documentation workflow it had been told to follow. The fix: judge the target
path and the command line separately, and never judge prose. Content is checked
only for executable files.

**2. `[0]` on a single-element PowerShell pipeline gives you a character.** A
pipeline returning one string returns a *scalar*, so `[0]` indexes into the string
and yields `C` rather than the path. Wrap it in `@(...)`. This silently punched a
hole in the path checks.

**3. Unknown tools need a fallback, but not the same one.** Mutation tools often do
not document their argument field names, so when no known path field matches, the
guard sniffs for a path-*shaped* value and prefers the shortest -- a path is far
shorter than the content blob beside it. If there is no path and no command at all,
it scans the whole blob, but **skips the escalation rules while doing so**, because
blob-matching prose is exactly what caused bug 1.

## Testing

The guard is a pure stdin-to-stdout filter, so it tests easily: pipe it a JSON tool
call and assert on `decision`.

```powershell
'{"toolCall":{"name":"read_file","args":{"Path":"C:\\u\\.ssh\\id_rsa"}}}' |
    powershell -NoProfile -File agent-guard.ps1
# {"decision":"deny","reason":"Blocked by the agent guard: this call touches a key or token file. ..."}
```

A ready-made suite lives in [`tests/guard.tests.ps1`](tests/guard.tests.ps1) -- 15 cases,
run it with `powershell -NoProfile -File tests/guard.tests.ps1`.

Cover at least: a benign read, a credential read, the secret CLI in a command, a
*blocked command appearing in prose* (must be allowed), the same command parked in
a `.ps1` (must be denied), reading its own rule file (allowed), editing it (denied),
empty stdin and malformed JSON (both `ask`).

## Requirements

Windows PowerShell 5.1 or later. No modules, no network calls. The script is ASCII
and BOM-less: PowerShell 5.1 mangles non-ASCII punctuation unless the encoding is
set explicitly on both read and write, so it avoids the problem entirely.

## License

MIT -- see [LICENSE](LICENSE).
