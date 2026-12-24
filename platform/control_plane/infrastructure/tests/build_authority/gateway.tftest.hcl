# The LiteLLM console's edge gate. Offline (mock providers, plan only), on the module itself.
# The mocks are those of the module's own mandatory_guardrail.tftest.hcl, which is put before this.

run "with_its_key_the_console_is_behind_the_gate" {
  command = plan
  variables {
    fsi_app_signing_secret = "signing-key-value"
    ava_ui_login_url       = "https://ava.example.com/"
  }

  assert {
    condition     = strcontains(nonsensitive(aws_cloudfront_function.auth[0].code), "signing-key-value") && strcontains(aws_cloudfront_function.auth[0].code, "litellm-admin")
    error_message = "the gate does not verify with this gateway's key and audience"
  }
  assert {
    condition     = [for f in one(aws_cloudfront_distribution.litellm.default_cache_behavior).function_association : f.event_type if f.event_type == "viewer-request"] == ["viewer-request"]
    error_message = "the gate is not in front of the console"
  }
}
