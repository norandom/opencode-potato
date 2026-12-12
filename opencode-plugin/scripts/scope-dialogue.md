Use this workflow for a local Git repository or the folders the user named.
For a patch, use `potato-code-review-changes`. If permission is denied, stop
and explain what could not run. Do not change the user's permissions.

## 1. Confirm the scope in OpenCode

Use the requested strategy with `start_scan`. The default is depth. Use
quick for a quick or budget-conscious review, and entry-points only when
explicitly requested. Preserve the user's folder restrictions. Pass file
and concurrency limits only when the user gives them.

Before any review work, show how many Git-tracked files are in scope out
of the repository total. Include the requested paths and the counts by
top-level folder. For depth, state the ceiling and how many files will
necessarily fall outside the depth pass. Do not equate eligibility with
completed review. If the server adjusted a requested limit, show both
values and wait for confirmation of the effective limit.

If the response says `ASK FIRST` or `ask` is true, pause in OpenCode.
Ask one combined question in the conversation. Show the actual defaults
and omit choices that the user has already made.

> Should I keep the proposed scope or restrict it to specific folders?
> What maximum number of files should receive a depth review, and how
> many reviewers may run at once?

Wait for the user's answer before continuing. Do not assume consent from
a missing client name or an unavailable question tool. If the user cancels,
stop. If they accept, keep the current run. If they revise the scope,
repeat the estimate with their choices and preserve earlier restrictions.
Do not ask again for decisions already confirmed. If the requested scope
cannot be honored, explain the difference and wait for a decision.
