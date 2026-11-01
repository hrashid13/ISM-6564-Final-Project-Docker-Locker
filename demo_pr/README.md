# Demo pull request

A small, self-contained PR used by `docker-locker demo`. It adds `DispatchWorker.cs`, a
background poller for the dispatch queue, and is deliberately kept apart from
`contoso-sample-C#-files/` so it does not change that folder's alerts, line numbers or
golden-set labels.

What the existing Contoso rules flag in it:

| Line | Rule | Note |
|---|---|---|
| 32 | SEC-004-INSECURE-RANDOM | `new Random()` for driver pickup codes |
| 41 | BUG-004-THREAD-SLEEP | `Thread.Sleep` in a background poller (debatable: a judgement for Agent 1) |

What the existing rules do NOT flag: `_poller.Abort()` on line 27. Part 1 of the demo
generates a rule from the policy "Do not invoke Thread.Abort() ..."; if the reviewer
approves it, part 2's scan flags line 27 too.
