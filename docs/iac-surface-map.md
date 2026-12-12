# Review the infrastructure a deployment describes

[All guides](README.md) · [Install](../README.md#install-in-opencode-v2)

The platform team is moving a billing worker to a new environment. The service owner expects it to use a dedicated identity and an existing database. Compare those expectations with the deployment files before approving the move.

## Scope

See [infrastructure coverage](README.md#infrastructure-coverage) for Ansible, standalone IAM exports and live AWS accounts.

Choose one environment's AWS or GCP Terraform, plain Kubernetes manifests, or both. This is a read-only review of local files. The map cannot confirm live cloud state. Keep remote modules, missing variable values and settings owned by other teams visible as gaps.

## Review a deployment design

1. Ask the platform owner which directory and variable set describe the planned deployment. Keep staging and production separate.
2. Give OpenCode the directory and the expected design.

   ```text
   @potato-iac-surface-map Map infra/staging. Compare the billing worker's declared identity and database access with our design. Cite the files and list anything that depends on inputs outside this checkout. Leave the configuration unchanged.
   ```

3. Read the identity and data store tables with the service owner. For each disputed relationship, check the cited declaration and record who can confirm the effective setting.
4. Save the agreed map with the deployment revision. If a relationship needs a configuration change, send that decision to the [hardening review](iac-vulnerability-scanning.md). Refresh the map after the change.

## In the AI SDLC

During DevOpsSec deployment planning, the platform owner can attach the reviewed relationships to the change request. Give the coding agent only the approved change and its acceptance criteria. The deployment owner still verifies the actual environment.
