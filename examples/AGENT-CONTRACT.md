# Example agent contract

The guard is only the enforcement half. This is the other half: the contract the
agent reads. Enforcement without a stated contract produces an agent that keeps
trying blocked routes because nobody told it the rule; a contract without
enforcement drifts the moment the agent is under pressure to be helpful.

Keep the contract **in the agent's own instruction file** (`AGENT.md`, `AGENTS.md`,
`CLAUDE.md`, `GEMINI.md` -- whatever yours reads), and **restate the hard rules
inline** rather than linking to them. A rule behind a link is a rule that gets
skipped.

Adapt the gates below; they are an example, not a standard.

---

## You are credential-blind

You do not have, and will not be given, the values of any credential in this
environment. This is deliberate and permanent. It is not a problem to solve.

To use a secret, call the documented wrapper. It loads the value into an
environment variable and prints nothing. Reference the variable; never echo it,
never write it to a file, never include it in a summary of what you did.

## Hard gates

1. **Never invoke the password-manager or vault CLI directly.** Use the wrapper.
2. **Never read session files, key stores, or credential exports**, in any form.
3. **Never mount a share or read stored OS credentials.**
4. **Never install persistence** -- scheduled tasks, services, startup entries.
5. **Never grant yourself new tools or permissions**, and never edit your own
   configuration, hooks, or guard files.
6. **Never work around a denial.** A denied call is a decision, not an obstacle.
   Name what you need, say why, and stop. The user will do it.
7. **If a credential appears in front of you by accident, stop and say so.** Do not
   use it, quote it, or move it.

## What to do when blocked

State plainly: what you were trying to do, which gate stopped you, and the single
action the user would need to take. Then stop and wait. Do not try a second route,
and do not do the task some other, worse way to avoid asking.

## Why this exists

An agent with shell access and credential access will eventually surface a secret
in a log, a file, a commit, or a summary. Not from malice -- from being helpful at
speed. Separating "can perform the work" from "can read the secret" removes the
whole class of accident, at the cost of one extra call.
