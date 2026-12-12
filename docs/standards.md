# CWE and OWASP coverage in Potato

[All guides](README.md) · [Supported languages and infrastructure](../README.md#supported-languages-and-infrastructure)

Potato has 74 deterministic infrastructure checks. Application reviews depend on the agent, the code it read and the evidence it recorded. A report with no findings cannot establish compliance with a standard.

| Workflow | What the result means |
| --- | --- |
| [Review changes](code-review-changes.md) or [review a repository](code-vulnerability-scanning.md) | The reviewer assigns a CWE to each finding. The [report writer](../rust/crates/potato-review/src/report.rs) uses it in Markdown and HTML and sets the SARIF `ruleId` to `CWE-<number>`. |
| [Map application access](code-surface-map.md) | The agent compares expected and observed controls using the [review method](../opencode-plugin/assets/knowledge/review-method/KNOWLEDGE.md). Unknowns identify gaps in evidence. |
| [Review infrastructure](iac-vulnerability-scanning.md) | `iac_check` returns Potato rule IDs and evidence. The CWE and OWASP columns below are suggested classifications for review, not fields emitted by the scanner. |
| [Map infrastructure access](iac-surface-map.md) | The map describes declared relationships. A public endpoint can be intentional. The map alone does not establish a weakness. |

## Application review examples

These are representative topics from the [access control matrix](../opencode-plugin/assets/knowledge/review-method/authz-matrix.md), [code review guidance](../opencode-plugin/assets/knowledge/review-method/sinks.md) and [AI review guidance](../opencode-plugin/assets/knowledge/review-method/ai-boundaries.md). The reviewer must confirm the specific behavior before assigning a CWE.

The identifiers below use [MITRE CWE](https://cwe.mitre.org/), the [OWASP Top 10 for web applications, 2025](https://owasp.org/Top10/2025/), the [API Security Top 10, 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/) and the [LLM Top 10, 2025](https://genai.owasp.org/llm-top-10/). The lists use different numbering.

| Issue under review | Example CWE | Related OWASP categories |
| --- | --- | --- |
| Missing or incorrect authorization for a record or action | [CWE-862](https://cwe.mitre.org/data/definitions/862.html), [CWE-863](https://cwe.mitre.org/data/definitions/863.html), [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | A01, API1, API5 |
| Changes to properties the caller cannot edit | [CWE-915](https://cwe.mitre.org/data/definitions/915.html) | API3 |
| Missing or incorrect authentication | [CWE-306](https://cwe.mitre.org/data/definitions/306.html), [CWE-287](https://cwe.mitre.org/data/definitions/287.html) | A07, API2 |
| SQL injection, OS command injection or cross-site scripting | [CWE-89](https://cwe.mitre.org/data/definitions/89.html), [CWE-78](https://cwe.mitre.org/data/definitions/78.html), [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | A05 |
| File access outside an allowed directory | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | A01 |
| Server-side request forgery | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | API7 |
| Deserialization of untrusted data or incorrect signature verification | [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | A08 |
| Hard-coded credentials | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | A07 |
| Sensitive information in logs | [CWE-532](https://cwe.mitre.org/data/definitions/532.html) | A09 |
| Unbounded resource consumption | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) | API4, LLM10 |
| Prompt injection or unsafe handling of model output | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html), [CWE-1426](https://cwe.mitre.org/data/definitions/1426.html) | LLM01, LLM05 |
| Agent tools operating with unnecessary privileges | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | LLM06 |
| Model context exposes data without authorization | [CWE-862](https://cwe.mitre.org/data/definitions/862.html) | LLM02 |

The bundled method also cites individual [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) requirements using version 5.0.0 identifiers. Those citations help a reviewer describe an expectation. Potato does not run a complete ASVS assessment.

## Infrastructure rule catalog

Each row corresponds to one entry in the [Rust rule catalog](../rust/crates/potato-iac-hardening/src/rules/mod.rs). The related [OWASP web categories](https://owasp.org/Top10/2025/) group similar concerns for triage. A01 covers access control, A02 configuration, A03 supply chain, A04 cryptography, A07 authentication and A09 logging and alerting. These are analogies for infrastructure settings. A dash means the setting alone is too broad for a useful mapping.

Read the condition before using a suggested CWE. For example, missing TLS enforcement alone cannot show that sensitive data crossed a network in clear text. A multi-part check may match only one of its listed concerns.

### AWS Terraform (28)

[Rule details and exceptions](../opencode-plugin/assets/skills/potato-iac-vulnerability-scanning/references/checks-aws.md)

| Potato ID | Condition reviewed | OWASP | Possible CWE |
| --- | --- | --- | --- |
| `AWS-NET-01` | Administration ports open to the internet | A02 | — |
| `AWS-NET-02` | All ports, or data-service ports, open to the internet | A02 | — |
| `AWS-NET-03` | Network ACL allows administration or all ports from the internet | A02 | — |
| `AWS-NET-04` | Public IP addresses assigned automatically | A02 | — |
| `AWS-NET-05` | Default security group not locked down | A02 | — |
| `AWS-NET-06` | VPC without flow logs | A09 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) |
| `AWS-S3-01` | Bucket made public by ACL | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-S3-02` | Bucket without a public access block | A02 | — |
| `AWS-S3-03` | Bucket encryption, versioning or access logs not configured | A02 / A04 / A09 | — |
| `AWS-DB-01` | Database or data service reachable from the internet | A02 | — |
| `AWS-ENC-01` | Storage not encrypted at rest | A04 | [CWE-311](https://cwe.mitre.org/data/definitions/311.html) |
| `AWS-ENC-02` | Traffic not encrypted in transit | A04 | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) |
| `AWS-IAM-01` | Administrator-equivalent permissions | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-IAM-02` | Wildcard action | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-IAM-03` | Privilege escalation or credential access without constraint | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-IAM-04` | Data or write access on every resource | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-IAM-05` | Role that anyone can assume | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-RES-01` | Resource policy open to everyone | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `AWS-IAM-06` | Long-lived IAM users with direct permissions | A01 | — |
| `AWS-EC2-01` | Instance metadata v1 allowed | A02 | — |
| `AWS-EC2-02` | Privileged container | A01 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |
| `AWS-EKS-01` | EKS API endpoint open to the internet | A02 | — |
| `AWS-EKS-02` | EKS secrets encryption or control-plane logging off | A04 / A09 | — |
| `AWS-LAMBDA-01` | Function or API reachable without authentication | A07 | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) |
| `AWS-ECR-01` | Image tags mutable or not scanned | A03 | — |
| `AWS-LOG-01` | CloudTrail incomplete | A09 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) |
| `AWS-LOG-02` | Service access logs off | A09 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) |
| `AWS-KMS-01` | KMS key rotation off | A04 | — |

### GCP Terraform (26)

[Rule details and exceptions](../opencode-plugin/assets/skills/potato-iac-vulnerability-scanning/references/checks-gcp.md)

| Potato ID | Condition reviewed | OWASP | Possible CWE |
| --- | --- | --- | --- |
| `GCP-NET-01` | Administration ports open to the internet | A02 | — |
| `GCP-NET-02` | All ports, or data-service ports, open to the internet | A02 | — |
| `GCP-NET-03` | Default or legacy network used | A02 | — |
| `GCP-NET-04` | Subnet without flow logs | A09 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) |
| `GCP-PUB-01` | Data or keys granted to a public principal | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `GCP-PUB-02` | Serverless endpoint invokable by anyone | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `GCP-GCS-01` | Bucket without public access prevention or uniform access | A02 | — |
| `GCP-GCS-02` | Bucket versioning or access logs off | A02 / A09 | — |
| `GCP-SQL-01` | Cloud SQL open to the internet | A02 | — |
| `GCP-SQL-02` | Cloud SQL with a public IP or without TLS enforcement | A02 / A04 | — |
| `GCP-REDIS-01` | Memorystore without AUTH or in-transit encryption | A04 / A07 | — |
| `GCP-IAM-01` | Basic roles granted | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `GCP-IAM-02` | Service account impersonation granted broadly | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `GCP-IAM-03` | Service account holds an administrator role | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `GCP-IAM-04` | Workload identity federation without an attribute condition | A01 | — |
| `GCP-IAM-05` | User-managed service account keys | A02 | — |
| `GCP-GCE-01` | Default compute service account used | A01 | — |
| `GCP-GCE-02` | VM with an external IP | A02 | — |
| `GCP-GCE-03` | Instance access hardening off | A02 | — |
| `GCP-GCE-04` | Shielded VM or IP forwarding | A02 | — |
| `GCP-GKE-01` | Control plane reachable from anywhere | A02 | — |
| `GCP-GKE-02` | Legacy authentication or metadata exposure | A02 / A07 | — |
| `GCP-GKE-03` | Nodes with public IPs | A02 | — |
| `GCP-GKE-04` | Cluster hygiene | — | — |
| `GCP-LOG-01` | Data Access audit logs not configured | A09 | [CWE-778](https://cwe.mitre.org/data/definitions/778.html) |
| `GCP-KMS-01` | KMS key rotation or deletion protection | A04 | — |

### Kubernetes (20)

[Rule details and exceptions](../opencode-plugin/assets/skills/potato-iac-vulnerability-scanning/references/checks-k8s.md)

The pod checks overlap with [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) on privileged containers, host namespaces, capabilities and running as non-root. A Potato result does not certify a namespace against the Baseline or Restricted profile.

| Potato ID | Condition reviewed | OWASP | Possible CWE |
| --- | --- | --- | --- |
| `K8S-POD-01` | Privileged container | A01 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |
| `K8S-POD-02` | Container runtime socket mounted | A02 | — |
| `K8S-POD-03` | Host namespaces shared | A02 | — |
| `K8S-POD-04` | Host filesystem mounted | A02 | — |
| `K8S-POD-05` | Dangerous capabilities added | A01 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |
| `K8S-POD-06` | Privilege escalation not blocked | A01 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |
| `K8S-POD-07` | May run as root | A01 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) |
| `K8S-POD-08` | hostPort used | A02 | — |
| `K8S-POD-09` | Container hardening missing | A02 | — |
| `K8S-POD-10` | No resource requests or limits | — | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) |
| `K8S-POD-11` | Service account token mounted by default | A01 | — |
| `K8S-POD-12` | Image not pinned | A03 | — |
| `K8S-POD-13` | Secrets passed as environment variables | A02 | — |
| `K8S-NET-01` | Service exposed outside the cluster without source restriction | A02 | — |
| `K8S-NET-02` | No NetworkPolicy | A02 | — |
| `K8S-ING-01` | NGINX ingress snippet annotations | A02 | — |
| `K8S-RBAC-01` | Wildcards in a Role or ClusterRole | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `K8S-RBAC-02` | Cluster-wide administrator granted broadly | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `K8S-RBAC-03` | Escalation-prone permissions | A01 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) |
| `K8S-CTRL-01` | Legacy cluster components deployed | — | — |

## Using the results in a pull request

Record the revision, input directories and resource counts. Check parse errors, skipped files, unresolved values and truncation before comparing results with an earlier scan. Keep the Potato ID with the evidence even when a reviewer adds a CWE or OWASP label.

For example, a `K8S-POD-01` result tells the workload owner that a container requests privileged mode. If the owner confirms the workload does not need those privileges, [CWE-250](https://cwe.mitre.org/data/definitions/250.html) describes the issue. If the privilege is required, record the justification and who approved it.

The inventory covers local declarations. [Unsupported inputs](README.md#infrastructure-coverage), live cloud state and controls outside the selected files remain outside the assurance provided by the report. Potato does not produce a CIS Benchmark, SOC 2 or ISO 27001 compliance score.
