---
name: potato-code-review-changes
description: "Security review of the code changes in the current git repository (uncommitted work, the branch, the last commit, or since a given base): new Potato sub-agents review the changed files in batches, looking for vulnerabilities, then a Markdown and SARIF report is written. Use when the user asks for a security review, a secure code review, a vulnerability check or a SAST pass of their changes, diff, branch, PR or commit."
---

# Review changes for security

Potato Review reads the changed files of a repository on the user's machine,
with new sub-agents that each review a batch of related files, and reports source-to-sink vulnerabilities with CWE,
severity and line. It needs the repository on disk: it works in Vibe CLI and
Vibe Desktop's Code mode, not in a Vibe Work conversation (there, in Work, a
tool called before `upgrade_execution_environment` answers that the execution
environment is not running, and the repository isn't there anyway: tell the
user to run it from Vibe Desktop's Code mode or Vibe CLI).

The tools are the Potato Review MCP tools (`start_review`, `review_status`,
`reset_file`, `review_report`, `open_report`, and the ones the sub-agents
use). Call them
directly when you have them as tools; otherwise call them from
`run_typescript` (find them once with `search_tool_functions` for "potato";
in Vibe CLI and Desktop they are `tools.mcp_potato_review.<tool>`).

They change no code: they write only their own run files under
`<repo>/.potato-review/`, which git ignores. If a Potato Review tool or a
sub-agent start is denied, don't retry it and don't work around it with other
tools. Tell the user what was denied and how to allow the Potato Review
tools, then stop:

- in Vibe Desktop's Code mode, pick **Auto Approve** in the mode picker left
  of the composer (hidden when the organization turns it off);
- or, in Vibe CLI and Desktop alike, add the plugin's 32
  `[tools."potato-review_<tool>"]` entries with `permission = "always"` to
  `~/.vibe/config.toml` (the block is in the plugin's README, "Install
  locally"), then start the review again in a new session;
- or answer "Always allow" each time Vibe asks about a Potato Review tool.

## 1. Start the run

Call `start_review` with `repo` set to the absolute path of the session's
working folder. Pass what the user asked for:

- "my uncommitted changes" → `mode: "uncommitted"`;
- "this branch" or "my PR" → `mode: "branch"`;
- "the last commit" → `mode: "last-commit"`;
- "since main", "against v2.3" → `base: "main"`, `base: "v2.3"`;
- a folder or files → `paths`;
- otherwise leave both out (`auto`).

It returns `run` (an absolute folder), the files to review, each with its
changed line ranges, and the review plan: the files split into batches, one
new sub-agent each, with each sub-agent's name and exact message. If there
is nothing to review, say so in one sentence, with the scope it used, and
stop.

Tell the user in one line what you are reviewing: the scope and the number of
files. With more than 15 files, say it will take a while. To scan the whole
repository rather than changes, use the `potato-code-vulnerability-scanning` skill.

## 2. Review the files: one new sub-agent per batch, at most 8 at a time

`start_review` ends with the review plan: the files split into batches
(related files together, at most 24 batches), each with its sub-agent's name
(`potato-1`, `potato-2`…) and its exact message. Start one new generic
sub-agent per batch (with `instructions`, not `config_name`: the generic
sub-agent keeps the Potato Review tools, which configured sub-agents don't
get), under that name, with exactly that message, all of its lines, and
nothing else. Each one reviews its batch's files one after the other, then
stops.

- Never give a sub-agent more work: never call `tools.agents.send_message`,
  and never pass a finished sub-agent another file or batch. A finished
  sub-agent stays finished; files it left unfinished go to the retry in the
  next step.
- Start only the plan's batches, under their names, and never more than 8 at
  once: the plan keeps the session under Vibe's 32 sub-agents.
- Do not review the files yourself, and do not pass the sub-agents your own
  opinion of the code.

In Vibe CLI and Desktop, sub-agents are started from `run_typescript` with
`tools.agents.spawn({ name, instructions, message })` (both `instructions`
and `message` set to the batch's message), `tools.agents.list({})` shows each
one's `status` (`running`, `idle` once finished, or `failed`), and you wait
for them with the top-level `wait` tool, not from a script:

1. One `run_typescript` script starts the first 8 batches (all of them if
   fewer).
2. Call `wait` alone, with `timeout_ms: 600000`. It returns as soon as a
   sub-agent finishes (a notification says which) or when the timeout ends.
3. One `run_typescript` script then calls `tools.agents.list({})` and, for
   each of yours that is no longer `running`, starts the next batch not
   started yet, so that at most 8 run at once. Return the names still
   running and the next batches to start.
4. Repeat 2 and 3 until every batch has been started and none is running.
   `review_status` shows how far each batch got.

Don't end your turn, and don't answer the user, while one of your
sub-agents is running or a batch is not started: after every script that
starts sub-agents, your next call is `wait`. Ending the turn early stops the
review (in a headless run, it ends the session and leaves files
unreviewed).

A step 3 script looks like this (fill in `queue` with the batches not started
yet, in the plan's order, and `mine` with the names you started):

```ts
const queue = [{ name: "potato-9", message: "…the batch's message, exactly…" } /* … */];
const mine = ["potato-1", "potato-2" /* … */];
const { agents } = await tools.agents.list({});
let running = agents.filter((a) => mine.includes(a.name) && a.status === "running").length;
const started: string[] = [];
while (running < 8 && queue.length > 0) {
  const next = queue.shift()!;
  await tools.agents.spawn({ name: next.name, instructions: next.message, message: next.message });
  started.push(next.name);
  running += 1;
}
return { statuses: agents.filter((a) => mine.includes(a.name)).map((a) => `${a.name}: ${a.status}`), started, notStarted: queue.map((q) => q.name) };
```

## 3. Check coverage

When none of your sub-agents is running any more, call `review_status`. If
files are not done, call `reset_file` with `unfinished: true`, once: it puts
every file not done back to pending and returns the retry plan (at most 4
new sub-agents, `potato-retry-1`…, each with its batch and exact message).
Start them as in step 2, at most 8 at a time, and wait for them. Do this
once: a file that is not done after the retry stays unreviewed, and the
report says so (failed, timeout or skipped). Never reset files while one of
your sub-agents is still running, and never submit or record findings for a
file yourself.

## 4. Report

Call `review_report`: it writes the reports and gives the report page's link
(no `open_report` needed). Then answer the user, briefly:

1. The scope and coverage: "Reviewed 6 of 6 changed files on branch …, with
   3 sub-agents". If coverage is incomplete, name the files not reviewed with
   their status (failed, timeout or skipped).
2. The findings, most important first, as returned: severity, class, and
   `file:line`, then one sentence on why, from the reasoning. Mark the ones
   outside the changed lines as pre-existing code the change touches. When a
   finding was also reported at other places, say so in a few words.
3. The report page's link `review_report` returned, as a Markdown link such as
   `[Open the report](http://127.0.0.1:…)`: a web page with every finding and
   the code around it (Vibe Desktop opens it in its browser panel; it works
   while this session is open). Then the paths of `report.html` (the same page,
   saved), `report.md` and `report.sarif` (SARIF opens in VS Code's SARIF
   viewer and in GitHub code scanning).
4. That findings come from reading the code, not from running it, so each one
   needs confirming.

Don't change any code unless the user asks. Offer to explain a finding in
depth or to fix it.

## Severity

The sub-agents rate findings with Potato's scale: see the knowledge
`vibe-security:severity-scale` (in the Plugin, at
`ai.mistral.vibe/knowledge/severity-scale/KNOWLEDGE.md`).
