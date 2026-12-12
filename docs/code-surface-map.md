# Check application access against the design

[All guides](README.md) · [Install](../README.md#install-in-opencode-v2)

A support team needs to view invoices. Product and engineering agree that only billing admins may change them. A map gives both teams a way to review that distinction before accepting generated code.

## Scope

Use a local application or feature folder you own. The map describes access controls visible in source. Identity provider settings and deployment policy may need confirmation from another owner. Use the [infrastructure map](iac-surface-map.md) for cloud configuration.

## Review a feature

1. Write the intended permissions in plain language. Ask the feature owner to confirm them before comparing them with the implementation.
2. In OpenCode, substitute the feature's actual directory.

   ```text
   @potato-code-surface-map Map the invoice feature in apps/billing. Compare the map with our policy that support may view invoices and billing admins may edit them. Keep unknowns visible and leave the source unchanged.
   ```

3. Open the saved `index.html`. Compare the relevant rows with the agreed roles. Ask the identity team about any decision made outside the repository. Treat an unknown as an open question.
4. Keep `index.html`, `security-map-data.js` and `security-map.json` together. Record who confirmed the policy and add the agreed permissions to the feature's acceptance tests.

## In the AI SDLC

Use the approved role descriptions in the next coding task. After the agent changes the feature, run the role tests and refresh the map. Have the product owner review any change in who can edit an invoice.
