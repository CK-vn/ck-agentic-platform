# Pinned LiteLLM release + the CK Secure mandatory guardrail module (Secure T07).
# Built by iac/terraform/modules/litellm/ecr.tf; LITELLM_VERSION is the exact release tag
# (variables.tf rejects floating tags). The module subclasses that release's Bedrock hook,
# so bump both together and rerun test_secure_guardrail_enforcement.py on the new pin.
#
# Plain `$LITELLM_VERSION`, never the dollar-brace form: the control plane's S3 packaging
# substitutes every dollar-brace UPPER_CASE placeholder in a template, which would rewrite
# this file and change the image tag Terraform hashes (backend
# test_redeploy_archive_carries_the_runtime_overlay_where_terraform_reads_it...).
ARG LITELLM_VERSION
FROM ghcr.io/berriai/litellm-database:$LITELLM_VERSION
# Next to config.yaml: LiteLLM resolves `ck_secure_guardrails.CKSecureBedrockGuardrail`
# relative to the config file's directory.
COPY ck_secure_guardrails.py /etc/litellm/ck_secure_guardrails.py
