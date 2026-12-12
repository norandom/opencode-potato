# Security review in the AI SDLC

[Install or update](../README.md#install-in-opencode-v2) · [Install from source](install.md#build-from-source) · [Build and test](development.md) · [CWE, OWASP and all 74 IaC checks](standards.md)

For a first review, pick one change whose intended behavior you know. Give the agent that expectation and the files it may read. Ask the person responsible for the feature to check one result against the source before the team decides how to use it.

Type `@potato-` in OpenCode and select a skill, or open `/skills` to search. Each guide includes a prompt you can adapt.

| AI SDLC stage | Question | OpenCode skill and guide | What to bring to review |
| --- | --- | --- | --- |
| Design | Which roles should be able to use this feature? | [`@potato-code-surface-map`](code-surface-map.md) | Access map and unanswered policy questions |
| Implementation | Did the patch preserve an existing guarantee? | [`@potato-code-review-changes`](code-review-changes.md) | Diff, evidence and regression test |
| Verification | How much of this service did we actually review? | [`@potato-code-vulnerability-scanning`](code-vulnerability-scanning.md) | Report and coverage gaps |
| Deployment planning | Does the environment match the approved design? | [`@potato-iac-surface-map`](iac-surface-map.md) | Resource relationships and owner decisions |
| Before deployment | Do these manifests meet our baseline? | [`@potato-iac-vulnerability-scanning`](iac-vulnerability-scanning.md) | Check IDs, exceptions and rerun results |

The plugin also registers two helpers, `potato-discover-entry-points` and `potato-review-file`. The review skills call them as needed. Start with one of the five guides above.

## Infrastructure coverage

| Input | What Potato can review |
| --- | --- |
| AWS and GCP Terraform | Local declarations, including supported AWS IAM policies and role settings. Missing inputs can leave questions unresolved. |
| Plain Kubernetes manifests | Recognized Kubernetes objects in YAML. Check the object count against the intended workload. |
| Ansible playbooks and roles | The agent can read text changes. The IaC server has no Ansible task, variable precedence or execution model. A YAML file count alone does not establish coverage. |
| AWS account or standalone IAM export | No live collector, AWS CLI integration or dedicated export parser. The Terraform review cannot confirm deployed state, drift or effective permissions. |

For a mixed repository, record unsupported inputs separately from reviewed resources. An empty inventory means nothing was evaluated for that scope.

## From a trial to a team practice

In an agentic coding session, separate review from editing. Have the agent explain what it read and where it's uncertain. Agree on the change before asking for a patch.

For Rugged DevOps, take a failure the team cares about and turn it into a test that survives the next rewrite. In a DevOpsSec pipeline, decide which repeatable checks belong in CI and who can approve an exception. Installing the plugin alone adds no CI gates.

Keep the decision with the change. A short PR note can be enough.

> Reviewed the billing export change at `<commit>`. The billing owner confirmed that only account admins may export. The role tests passed. The scheduled export runs separately and still needs review by the jobs team.

Treat reports as source material. Check your team's data policy before sending code to a model or sharing reports with another team.
