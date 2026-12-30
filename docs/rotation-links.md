# Official credential rotation guides

The optional `rotate_url` in each bundled provider-specific rule points to a provider-owned guide or key settings page. It does not contain the detected credential, and is never constructed from a finding. Use the instructions for the actual credential type and account; a link is guidance, not an automatic revocation action.

| Rule | Provider source |
| --- | --- |
| `airtable-personal-access-token` | [https://support.airtable.com/articles/9934989703-creating-personal-access-tokens](https://support.airtable.com/articles/9934989703-creating-personal-access-tokens) |
| `anthropic-key` | [https://platform.claude.com/docs/en/manage-claude/api-keys](https://platform.claude.com/docs/en/manage-claude/api-keys) |
| `aws-access-key` | [https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html) |
| `aws-secret-key` | [https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html](https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html) |
| `azure-storage-key` | [https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage](https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage) |
| `digitalocean-token` | [https://docs.digitalocean.com/reference/api/create-personal-access-token/](https://docs.digitalocean.com/reference/api/create-personal-access-token/) |
| `discord-bot-token` | [https://support-dev.discord.com/hc/en-us/articles/6470840524311-Why-can-t-I-copy-my-bot-s-token](https://support-dev.discord.com/hc/en-us/articles/6470840524311-Why-can-t-I-copy-my-bot-s-token) |
| `docker-hub-token` | [https://docs.docker.com/security/access-tokens/](https://docs.docker.com/security/access-tokens/) |
| `github-pat` | [https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) |
| `github-token` | [https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation) |
| `gitlab-token` | [https://docs.gitlab.com/security/tokens/](https://docs.gitlab.com/security/tokens/) |
| `google-api-key` | [https://docs.cloud.google.com/docs/authentication/api-keys](https://docs.cloud.google.com/docs/authentication/api-keys) |
| `google-oauth-secret` | [https://developers.google.com/workspace/guides/manage-credentials](https://developers.google.com/workspace/guides/manage-credentials) |
| `groq-key` | [https://console.groq.com/keys](https://console.groq.com/keys) |
| `huggingface-token` | [https://huggingface.co/docs/hub/security-tokens](https://huggingface.co/docs/hub/security-tokens) |
| `linear-api-key` | [https://linear.app/docs/api-and-webhooks](https://linear.app/docs/api-and-webhooks) |
| `notion-token` | [https://developers.notion.com/guides/connections-and-tokens/share-a-connection](https://developers.notion.com/guides/connections-and-tokens/share-a-connection) |
| `npm-token` | [https://docs.npmjs.com/revoking-access-tokens/](https://docs.npmjs.com/revoking-access-tokens/) |
| `openai-key` | [https://help.openai.com/en/articles/9132009-how-can-i-view-the-users-or-organizations-associated-with-an-api-key](https://help.openai.com/en/articles/9132009-how-can-i-view-the-users-or-organizations-associated-with-an-api-key) |
| `openrouter-key` | [https://openrouter.ai/docs/api/api-reference/api-keys/delete-an-api-key](https://openrouter.ai/docs/api/api-reference/api-keys/delete-an-api-key) |
| `postman-api-key` | [https://learning.postman.com/docs/administration/managing-your-team/managing-api-keys/](https://learning.postman.com/docs/administration/managing-your-team/managing-api-keys/) |
| `pypi-token` | [https://docs.pypi.org/your-account/managing-your-account/](https://docs.pypi.org/your-account/managing-your-account/) |
| `rubygems-key` | [https://guides.rubygems.org/api-key-scopes/](https://guides.rubygems.org/api-key-scopes/) |
| `sendgrid-key` | [https://www.twilio.com/docs/sendgrid/api-reference/api-keys/delete-api-keys](https://www.twilio.com/docs/sendgrid/api-reference/api-keys/delete-api-keys) |
| `shopify-token` | [https://shopify.dev/docs/apps/build/authentication-authorization/legacy/admin-custom-apps](https://shopify.dev/docs/apps/build/authentication-authorization/legacy/admin-custom-apps) |
| `slack-token` | [https://docs.slack.dev/reference/methods/auth.revoke/](https://docs.slack.dev/reference/methods/auth.revoke/) |
| `slack-webhook` | [https://slack.com/help/articles/360003125231-Remove-apps-and-custom-integrations-from-your-workspace](https://slack.com/help/articles/360003125231-Remove-apps-and-custom-integrations-from-your-workspace) |
| `stripe-key` | [https://docs.stripe.com/keys](https://docs.stripe.com/keys) |
| `supabase-key` | [https://supabase.com/docs/guides/getting-started/api-keys](https://supabase.com/docs/guides/getting-started/api-keys) |
| `telegram-bot-token` | [https://core.telegram.org/bots/tutorial](https://core.telegram.org/bots/tutorial) |
| `vault-token` | [https://developer.hashicorp.com/vault/docs/concepts/tokens](https://developer.hashicorp.com/vault/docs/concepts/tokens) |
| `xai-key` | [https://docs.grok.com/developers/faq/security](https://docs.grok.com/developers/faq/security) |


Some rules cover more than one credential type:
- AWS temporary credentials require [session/permission revocation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html) rather than deleting an IAM user's long-term key.
- Supabase personal access tokens have [separate management instructions](https://supabase.com/docs/guides/platform/personal-access-tokens).
- Vault batch tokens are not individually revocable like service tokens; see the token concepts guide for their lifetime and parent-token behavior.
- PyPI and TestPyPI accounts are separate: use the account settings for the service that issued the token.
- GitLab and Shopify have multiple token types; follow the corresponding credential-specific documentation from the provider.

The `db-url-password`, `private-key`, and `kubeconfig-credential` rules intentionally have no URL: the owning service cannot be inferred safely.
