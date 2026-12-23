# Pinned LiteLLM release + the CK Secure mandatory guardrail module (Secure T07).
# Built by iac/terraform/modules/litellm/ecr.tf; LITELLM_VERSION is the exact release tag
# (variables.tf rejects floating tags). The module subclasses that release's Bedrock hook,
# so bump both together and rerun test_secure_guardrail_enforcement.py on the new pin.
ARG LITELLM_VERSION
FROM ghcr.io/berriai/litellm-database:${LITELLM_VERSION}
# Next to config.yaml: LiteLLM resolves `ck_secure_guardrails.CKSecureBedrockGuardrail`
# relative to the config file's directory.
COPY ck_secure_guardrails.py /etc/litellm/ck_secure_guardrails.py
