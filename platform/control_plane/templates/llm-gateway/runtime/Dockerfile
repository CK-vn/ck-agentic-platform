# Pinned LiteLLM release + the CK Secure mandatory guardrail module (Secure T07).
#
# THE PIN IS litellm-upstream.json, the single source for this build: the Terraform build
# (iac/terraform/modules/litellm/ecr.tf), the image tag and rollout identity
# (secure.guardrails.expected_image_tag), the offline verifier
# (backend/scripts/verify-litellm-overlay-image.sh) and the in-container startup check all
# read it. Both build args are required: an empty LITELLM_DIGEST makes FROM an invalid
# reference, so a mutable tag alone can never be built. The module subclasses that exact
# release's Bedrock hook, so a new pin means a new reviewed digest + sdk_files_sha256 and a
# rerun of the runtime and image tests.
#
# Plain dollar-NAME form only, never the dollar-brace form: the control plane's S3
# packaging substitutes every dollar-brace UPPER_CASE placeholder in a template, which
# would rewrite this file and change the image tag Terraform hashes.
ARG LITELLM_VERSION
ARG LITELLM_DIGEST
FROM ghcr.io/berriai/litellm-database:$LITELLM_VERSION@$LITELLM_DIGEST
# Next to config.yaml: LiteLLM resolves `ck_secure_guardrails.CKSecureBedrockGuardrail`
# relative to the config file's directory. The pin goes with it: --startup checks the
# installed SDK bytes against sdk_files_sha256 before the proxy may start.
COPY ck_secure_guardrails.py ck_coding_decision_event.py ck_responses_parser.py ck_responses_wire.py ck_protected_readiness.py litellm-upstream.json /etc/litellm/
