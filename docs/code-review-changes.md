# Review an agent's patch before merge

[All guides](README.md) · [Install](../README.md#install-in-opencode-v2)

An agent refactored billing exports. The reviewer wants to know whether the change preserved the admin-only rule. Start with the patch while the author still has the reason for it in mind.

## Scope

Choose one Git comparison, such as uncommitted changes, the last commit or a branch against a named base. Confirm the file list with the author. A diff review leaves unchanged parts of the service outside the main review.

## Walk through the change

1. Write down who should be able to export and which existing test describes that behavior.
2. Open the repository in OpenCode. For a committed patch, ask the agent to use the following scope.

   ```text
   @potato-code-review-changes Review the last commit. Check the billing export change against our admin-only rule. Show the comparison and files reviewed. Leave the source unchanged.
   ```

3. Compare the reported scope with the PR. If the branch spans several commits, repeat with the PR's actual base. Read the cited lines alongside the test before accepting a conclusion.
4. Ask the author to add any missing regression case. Run the relevant tests and review the revised diff. Record the commit and test result in the PR.

## In the AI SDLC

During agentic coding, let the reviewer decide when to switch from review to editing. For DevOpsSec, link the Markdown report in the PR or use the SARIF file with an existing importer. Keep the saved report if the team needs it after the local viewer closes.
