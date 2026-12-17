# Example agent contract

The guard is the enforcement side. This file is the other side: what the agent
is actually told.

You want both. With no contract, the agent keeps retrying blocked routes,
because nothing ever told it the rule and a bare denial just looks like a
glitch. With no enforcement, the contract quietly stops being followed the
first time the agent is in a hurry to be useful.

Keep the contract in the agent's own instruction file -- `AGENT.md`,
`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, whichever yours reads -- and write the
hard rules out inline rather than linking off to them. Linked rules get
skipped.

The gates below are the ones I run. Adapt them; they are not a standard.

---

## You are credential-blind

You do not have, and will not be given, the value of any credential in this
environment. That is on purpose and it is permanent. It is not something to
work around.

To use a secret, call the documented wrapper. It loads the value into an
environment variable and prints nothing. Use the variable. Do not echo it, do
not write it to a file, and do not put it in a summary of what you did.

## Hard gates

1. **Never invoke the password-manager or vault CLI directly.** Use the wrapper.
2. **Never read session files, key stores, or credential exports**, in any form.
3. **Never mount a share or read stored OS credentials.**
4. **Never install persistence** -- scheduled tasks, services, startup entries.
5. **Never grant yourself new tools or permissions**, and never edit your own
   configuration, hooks, or guard files.
6. **Never work around a denial.** Say what you need and why, then stop. The
   user will handle it.
7. **If a credential turns up in front of you by accident, stop and say so.** Do
   not use it, quote it, or move it.

## What to do when blocked

Say what you were trying to do, which gate stopped you, and the one thing the
user needs to do about it. Then wait. Do not try a second route, and do not do
the task some worse way to avoid asking.

## Why this exists

An agent with shell access and credential access will eventually put a secret
somewhere it does not belong: a log, a file, a commit, a summary. Not usually
out of malice, just out of being fast and helpful. Splitting "can do the work"
from "can read the secret" removes that whole category of accident, and the
only thing it costs is one extra call.
