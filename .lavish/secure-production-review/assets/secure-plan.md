# Secure Production Live Data Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. User requested review/plan first: this document does not authorize implementation yet. Respect the user's limit of one supporting agent; do not create a fresh agent per task without further authorization.

**Goal:** Loại dữ liệu giả khỏi Secure production và hoàn tất các luồng có dữ liệu, enforcement, audit và integration evidence thật.

**Architecture:** CK Secure giữ UI/RBAC/approval và adapters. LiteLLM thực thi inference controls, Bedrock kiểm tra nội dung, Langfuse lưu telemetry/evaluation, AgentCore thực thi Cedar cho tool access. Async jobs dùng SQS/Lambda; mọi dữ liệu có provenance và dependency state.

**Tech Stack:** React/TypeScript/Vite, FastAPI/Pydantic/boto3, Cognito, DynamoDB, Secrets Manager, ECS/SSM, SQS/Lambda/EventBridge/S3, LiteLLM v1.106.6, Langfuse 4.79.0, Bedrock/AgentCore.

**Spec:** [Secure review và thiết kế](../specs/2026-12-22-secure-live-data-design.md).

## Global Constraints

- Phạm vi là `/secure/*` và các điểm approval/deployment bắt buộc để Secure có hiệu lực. Giữ toàn bộ thay đổi hiện có trong working tree.
- Account/region implementation là deployment hiện tại, `us-east-1`; re-inventory trước khi ghi AWS. Giữ 2 gateway, Langfuse và dữ liệu đang dùng.
- Trạng thái nguồn chính xác: `live`, `empty`, `not_configured`, `unavailable`, `partial`, `stale`. Không biến upstream failure thành số 0 hoặc danh sách rỗng có nhãn live.
- Không browser master key/shared vendor-admin session; không master-key fallback cho inference. Actor từ JWT xác minh. Secret mới dùng reference; Terraform state vẫn cần kiểm soát như sensitive storage.
- Production guardrail dùng numeric published version; `DRAFT` chỉ ở test. API test/evaluation phải ghi `is_test=true`, tách khỏi production activity.
- Approval trước side effect, distinct approvers, quorum/expiry, exact target revision, single-use execution. Lỗi policy store không thành allow.
- Trace metadata-only mặc định. Không giả định vendor Enterprise feature hoặc latest docs có trong version pin.
- 2 tables mới, SQS/DLQ, Lambda Python 3.12 timeout 300s/concurrency 2/batch 1, EventBridge 60s, UI feed poll 15s. Long command trả 202 trong 2s.
- Không gửi email/Slack thật khi chưa có destination được owner duyệt. Test notification qua SQS.
- Không triển khai thay đổi ở lượt review/plan này. Khi được duyệt: main agent triển khai tuần tự, tối đa 1 supporting reviewer; review từng mốc.

## Review Focus

1. Vendor timeout/403/partial pagination trong khi có dữ liệu cũ: UI phải phân biệt stale/partial/unavailable và zero thật. Tests: T01/T05/T10.
2. Viewer, client-supplied team/use case và omitted virtual key: không lấy được admin session, secret hoặc vượt policy. Tests: T02/T06/T07.
3. Approval đồng thời, self-approval và đổi config sau approve: không side effect sớm, không chạy đôi, không dùng approval cũ. Tests: T04/T15.
4. Stream/cache/retry/outage: không rò output trước verdict, không dùng verdict cũ, không cộng đôi spend hoặc che trace loss. Tests: T05/T07/T10/T15.
5. Provider registry, policy attachment và job success trông hợp lệ nhưng runtime chưa áp dụng: show desired/observed state, phải có E2E evidence. Tests: T03/T08/T09/T11/T12/T13/T14.

## Deliveries, dependencies và định nghĩa hoàn tất

Thứ tự thực thi: **T01 → T02 → T04 → T03 → T05 → T06 → T07 → T08 → T09 → T10 → T11 → T12 → T13 → T14 → T15**.

- Release P0: T01/T02/T04. Có thể ship trước toàn bộ dashboard; các capability chưa nối hiện trạng thái rõ.
- Release P1: T03/T05/T06, nối pilot LiteLLM → Langfuse và quản lý key thật.
- Release P2: T07/T08/T09, guardrail runtime/tools/validation thật.
- Release P3: T10/T13/T14, observability/alert/report thật.
- Release P4: T11/T12 và approval adoption, Policy/Identity thật.
- Release P5: T15, acceptance cả hai gateway và production cutover.

Một task chỉ complete khi có test/evidence tương ứng. Capability cần license, IdP config hoặc AWS availability còn thiếu phải ghi blocked; không dùng việc ẩn mock để tuyên bố feature đã implement.

Các path dưới đây tính từ `platform/control_plane/`, trừ `docs/`.

---

### T01 — Gỡ số liệu giả và chuẩn hóa trạng thái nguồn

**Files:** Create `backend/src/secure/__init__.py`, `backend/src/secure/contracts.py`, `frontend/src/api/secure.ts`, `frontend/src/components/secure/SourceState.tsx`. Modify `frontend/src/components/Guardrails.tsx`, `Policy.tsx`, và các mounted panels `guardrails/GuardrailMetricsDashboard.tsx`, `GuardrailRealtimeFeed.tsx`, `GuardrailAlerting.tsx`, `GuardrailTestSuite.tsx`, `GuardrailComplianceReports.tsx`, `GuardrailAuditTrail.tsx`, `GuardrailPlayground.tsx`, các tools và `policies/PolicyObservability.tsx`, `PolicyPlayground.tsx`, `PolicyTools.tsx`, `PolicySelector.tsx`.

**Interfaces:** Produces `SourceResult[T]` theo spec; `SourceState({state, source, children})`; cùng type TypeScript. Unconnected panel dùng `not_configured`, không import fixture. Template/ví dụ authoring giữ nhãn và không giả kết quả.

- [ ] Viết `backend/tests/test_secure_source_contract.py::test_unavailable_has_no_numeric_data` và `frontend/src/tests/secure-production-sources.test.tsx`: successful zero hiển thị 0; 403/timeout hiển thị unavailable; 1/2 source lỗi hiển thị partial; chưa nối không có KPI.
- [ ] Chạy test fail, xác nhận các giá trị `124,892`, `48,291` và event random hiện tại bị phát hiện trong mounted Secure views.
- [ ] Cài contract và thay mock results bằng explicit state; bỏ timer/random event/result generator khỏi production import closure. Giữ thật Guardrail CRUD/Coverage/Policy Audit hiện có; không thay chúng bằng not_configured toàn bộ.
- [ ] Chạy targeted frontend tests, `npm run build`; browser smoke từng route trong 5 module. Không request upstream mà vẫn hiện “Live” phải fail.
- [ ] Review source diff, lưu route→panel→provider ledger và commit riêng `fix: remove fabricated Secure production data`.

### T02 — Khóa shared-admin handoff và đường secret

**Files:** Modify `backend/src/api/routes/fsi_sso.py`, `llm_gateway.py`, `identity_providers.py`, `backend/src/services/deployment_service.py`, `s3_delivery_service.py`, `frontend/src/components/LLMGateway.tsx`, `Observability.tsx`, `frontend/src/lib/fsiAppLink.ts`, template `llm-gateway/.../cf_auth.js.tftpl`, Foundation `modules/langfuse/lambda_auto_login.js`, `lambda_edge.tf`; new `backend/src/secure/access.py`, `backend/src/secure/secrets.py`.

**Interfaces:** `authorize_secure_command(principal, action, integration_id) -> AuthorizedActor`; `SecretReference(secret_arn, json_field?)`; `store_secret_input(principal, kind, value) -> SecretReference` (ADMIN only, value write-only). No new generic viewer-to-vendor-admin handoff. Non-Secure FSI app handoffs continue only within existing explicit app access scope.

- [ ] Viết `test_secure_vendor_access.py`: viewer không nhận admin handoff/cookie; không có master key trong network/bundle/storage; generic token không mở Secure vendor console; authorized platform metadata read vẫn hoạt động.
- [ ] Viết `test_secure_secret_references.py`: deployment JSON/DDB/source archive chỉ có ARN/reference; confidential IdP secret không được đọc lại. Test omitted inference key bị reject, không chọn master.
- [ ] Thay iframe shared admin bằng CK read-only connection state đến khi native CK screens T06/T10 hoàn tất. Chặn Secure auto-login cả ở backend lẫn edge; vendor admin riêng dùng xác thực cá nhân được hỗ trợ, không tự tạo shared session khác.
- [ ] Migrate secret business rows theo inventory; giữ encrypted state như sensitive. Cut off session issuance, rồi rotate master/vendor-admin credentials có khả năng đã đi qua browser; giữ `LITELLM_SALT_KEY` cố định, canary kiểm tra existing virtual keys/database sau rotation. Ghi reconciliation nếu không thể tự migrate một secret cũ.
- [ ] Chạy RBAC/secret tests + browser viewer/operator/admin matrix; review IAM/edge diff trước deploy P0; commit `fix: enforce Secure role and credential boundaries`.

### T03 — Registry, lựa chọn gateway và capability probe

**Files:** Create `backend/src/secure/registry.py`, `backend/src/api/routes/secure_integrations.py`, `frontend/src/components/secure/IntegrationSelector.tsx`, `frontend/src/hooks/useSecureIntegration.ts`. Modify `backend/src/main.py`, `api/routes/llm_gateway.py`, `frontend/src/components/LLMGateway.tsx`, `infrastructure/aws-backend/generate.py`, `templates/llm-gateway/iac/terraform/outputs.tf` và generated stacks.

**Interfaces:** `list_bindings(principal) -> SourceResult[list[PublicIntegration]]`; `get_binding(id) -> IntegrationBinding`; `probe_binding(id) -> CapabilityReport`; GET `/secure/integrations`; ADMIN POST `/secure/integrations/discover` và `/{id}/verify`. Config rollout có `desired_revision/observed_revision/rollout_state`.

- [ ] Viết `test_secure_registry.py`: scan order đảo ngược không đổi selection; GET không ghi; DDB lỗi không tạo stub; gateway 2 có secret đúng, không dùng secret pilot; pagination/binding sai region có state đúng.
- [ ] Discover 2 deployment theo logical role trong spec và operator-local receipt, resolve ID thực từ AWS; resolve thiếu ECS outputs bằng actual tagged inventory + xác nhận endpoint match; không đoán tên service rồi ghi. Match Langfuse project/seed secret qua registry hiện có và foundation outputs, không sửa SQL trực tiếp.
- [ ] Probe đúng image/version: APIs keys/spend/guardrails/OTel, Langfuse Basic-auth project API và Metrics v2, Bedrock/AgentCore capabilities. Hiển thị license/permission/version mismatch rõ; không silent fallback latest API.
- [ ] Tạo integration store/IAM theo exact ARNs từ inventory, gồm gateway thứ hai; tách read adapter credentials với config rollout permissions. Admin chỉ được cập nhật known binding và validated config, không arbitrary URL/YAML/provider callback.
- [ ] Pass `test_secure_registry.py`, API/browser switch cả hai gateways; commit `feat: add verified Secure integration bindings`.

### T04 — Authorization/approval trước side effect

**Files:** Modify `backend/src/services/approval_policy_engine.py`, `backend/src/api/routes/approval_requests.py`, `approval_policies.py`, `deployments.py`, các Secure mutating routes; create `backend/src/secure/commands.py`; modify `frontend/src/components/approvals/ApprovalPoliciesLanding.tsx`, `ApprovalQueueLanding.tsx`.

**Interfaces:** `prepare_command(actor, action, target, revision, idempotency_key) -> CommandIntent`; `cast_vote(actor, intent_id, decision) -> ApprovalState`; `claim_execution(intent_id, revision) -> ExecutionLease`. Vote dùng policy snapshot server-side; condition/transaction guards pending→final→claimed. Protected operations khai báo action và gọi cùng gate.

- [ ] Viết `test_secure_approval_execution.py`: deny, unreadable policy, pending, expiry đều có zero S3 archive upload/SFN/key-activation/provision call; payload không tự đặt role/quorum/approval terms.
- [ ] Viết `test_secure_approval_races.py`: quorum=2 cần hai principal khác requester; duplicate votes không tăng quorum; concurrent approve/deny/expire và retry execute chỉ một winner; revision thay đổi trả 409/requires new approval.
- [ ] Dời gate trước delivery/provision; unreadable policy trả 503; có intent/pending được persist nhưng chưa side effect. Dùng transaction và idempotent dispatch cho execution sau approve. Thất bại sau external call phải reconcile trạng thái, không chạy lại mù.
- [ ] Tắt production “Simulate request” ghi queue thật; thay bằng read-only match preview. Áp gate cho key/config, guardrail binding/publish/delete, Policy mode, IdP activation và deploy/delete đã khai báo supported; UI scope được dẫn xuất từ coverage map.
- [ ] Chạy approval regression + concurrency tests và canary no-side-effect test; commit `fix: require valid approval before protected operations`.

### T05 — Adapters và LiteLLM → Langfuse telemetry thật

**Files:** Create `backend/src/secure/clients/__init__.py`, `clients/litellm.py`, `clients/langfuse.py`, `backend/src/secure/telemetry.py`; modify gateway template `modules/litellm/config.tf`, `ecs.tf`, `secrets.tf`, optional startup validator; reuse `services/langfuse_provisioning.py` seed reference và `spend_aggregator.py` parsing concepts, không browser/tRPC provisioning.

**Interfaces:** `LiteLLMClient(binding).capabilities()/list_models()/list_usage(window,cursor)`; `LangfuseClient(binding).list_observations(window,cursor)/metrics(query)`; `correlate_usage(records) -> SourceResult[UsageSummary]`. Preserves gateway ID, request/attempt IDs, project và test provenance; no master returned by serializers.

- [ ] Viết `test_secure_vendor_contracts.py`: pinned real-response fixtures, v4 Metrics v2 shape, 401/403/429/5xx/timeout/partial page; không parse mọi numeric field thành spend; upstream failure không phải empty.
- [ ] Viết canary contract `tests/integration/test_secure_trace_link.py`: scoped key gọi Nova, một completion→một logical request, stream chunks không tăng count, request ID map sang Langfuse observation; retry có attempts; probe nhận capabilities thực của image pin.
- [ ] Bật `langfuse_otel` trên pilot qua config revision/secret injection; metadata-only filter trước export và message logging off. Reject client-controlled callback-disable header hoặc tenant attribution override. Không bật callback cũ `langfuse` song song làm trace đôi.
- [ ] Fault-test Langfuse unavailable: inference vẫn giữ auth/guardrail; exporter failure/drop có counter/state; đo ingestion lag và xuất `expected_delay_s`, không claim zero-loss. Pass PII marker absence trong exporter payload/CloudWatch/Langfuse.
- [ ] Run contract/canary tests, reconcile observed revision, lưu sanitized evidence và commit `feat: connect verified gateway telemetry to Langfuse`.

### T06 — CK Gateway UI và virtual-key lifecycle

**Files:** Modify `frontend/src/components/LLMGateway.tsx`, `frontend/src/components/llm-gateway/{GatewayOverview,GatewayConfig,VirtualKeys,ModelCatalog,SpendDashboard,AuditLog,Playground}.tsx`, `frontend/src/api/llmGateway.ts`, `backend/src/api/routes/llm_gateway.py`; reuse methods trong `services/litellm_provisioning.py` sau kiểm tra active caller/contract.

**Interfaces:** Existing gateway routes được chuẩn hóa theo SourceResult; extend key request có `duration`, server-derived `team_id/use_case_id`, allowed `models/max_budget/rpm_limit/tpm_limit`. New DELETE `/{gateway_id}/virtual-keys/{key_id}` và POST `/{gateway_id}/virtual-keys/{key_id}/rotate`, sau command approval khi policy yêu cầu. Key plaintext chỉ show-once tới authorized creator.

- [ ] Viết `test_secure_key_lifecycle.py` và `secure-gateway.test.tsx`: viewer list chỉ alias/suffix; create bounds model/budget; stale/upstream error không thành no keys; revoke/expiry/rotation có trạng thái thật; browser reload không giữ plaintext key.
- [ ] Dùng CK tabs theo selected integration thay shared iframe. Model `configured`, `available`, `permission_denied` phân biệt; không chỉ suy từ list config hoặc tự chấp nhận marketplace agreement.
- [ ] Playground nhận key đã chọn/scoped service key cho actor, không nhận master; preserve attribution và provider error thật, xử lý stream cancel/timeout. Không giả định Codex Responses/Kiro compatibility chỉ vì Chat Completions pass.
- [ ] Canary một key giới hạn $1/7 ngày, 10 RPM, 20k TPM; chứng minh allowed/denied model, expiry/revoke và exhausted test budget/rate limit với nguồn request counts thật. Dọn key thử sau acceptance.
- [ ] Run targeted API/UI/contract tests; commit `feat: ship scoped Secure gateway management`.

### T07 — Mandatory guardrail binding và Playground thật

**Files:** Create `backend/src/secure/guardrails.py`, `api/routes/secure_validation.py`; modify `api/routes/guardrails.py`, `services/guardrail_service.py`, `govern_guardrail_check_service.py`, gateway `config.tf/ecs.tf`, `frontend/src/components/guardrails/{GuardrailPlayground,GuardrailLivePreview,GuardrailAssignmentView}.tsx`. Chỉ nếu native pinned semantics thiếu: create gateway `runtime/ck_secure_guardrails.py` và Docker image overlay pin cùng version.

**Interfaces:** `evaluate_guardrail(actor, binding_id, guardrail_id, version, direction, text, is_test) -> GuardrailEvaluation`; `plan_guardrail_binding(actor, integration_id, scope, numeric_version, mode) -> CommandIntent`; read effective binding gồm runtime revision. Normalize `allowed/blocked/anonymized/error`, không gọi mọi intervention là block.

- [ ] Viết `test_secure_guardrail_enforcement.py`: missing/wrong version, no key, fake team, omitted/empty client guardrails và disable-callback header không bỏ qua mandatory controls; scope resolution deterministic server-side.
- [ ] Viết provider contract: allowed input, blocked input không invoke model; anonymization trả transformed text; observe-only ghi would-block khác enforce. Standalone ApplyGuardrail test tách khỏi gateway inference proof.
- [ ] Dùng native key/team guardrail assignment + default-on nếu pinned contract chứng minh được; nếu không, implement hook từ cùng binding. Validator/startup/readiness phải từ chối thiếu/invalid mandatory guardrail; không cho service healthy với policy bị bỏ qua.
- [ ] Test strict streaming output và cache bằng canary marker: không phát raw blocked/PII trước verdict; cache partition/invalidate theo binding version; guardrail API error chặn protected request. Nếu streaming chưa đạt, disable protected streaming và show unsupported đến khi pass, không quảng cáo full coverage.
- [ ] Run unit/provider/E2E tests, rollback revision drill giữ enforcement, commit `feat: enforce versioned guardrails on gateway requests`.

### T08 — Hoàn tất Guardrail version/tools/reasoning

**Files:** Modify `api/routes/guardrails.py`, `services/guardrail_service.py`, `frontend/src/components/guardrails/{GuardrailVersionHistory,GuardrailComparison,GuardrailImportExport,AutomatedReasoningPanel,DeniedTopicsBuilder,GroundingThresholdTuner,RegexPatternBuilder}.tsx`; reuse `api/routes/govern_guardrails.py` Automated Reasoning inventory, add job command trong `secure_validation.py` nếu API capability có.

**Interfaces:** GET `/guardrails/{id}/versions`, GET `/{id}/versions/{version}`, POST `/guardrails/import/validate` (dry-run), approved import/apply command, GET version export. Comparison dùng two real snapshots. AR create/build/validate dùng `Job`, không random result. Unsaved test draft là temporary resource với TTL/reconciliation ledger.

- [ ] Viết `test_secure_guardrail_tools.py`: import invalid không ghi; full replacement không mất crossRegion/KMS/unsupported policy members; round-trip export/import giữ semantic config; compare/history khớp AWS.
- [ ] Implement real version/history/revision snapshots, validated import → actual persisted resource, export đúng selected ID/version. Không dựng lịch sử tác giả trước khi CK bắt đầu audit.
- [ ] Topics/grounding test gọi Bedrock với source/context đúng; precision/recall chỉ tính từ dataset có labels. Regex chạy local ghi rõ; không đổi thành một inference call vô nghĩa.
- [ ] AR capability probe + real job theo AWS API; permission/region không hỗ trợ hiện blocked; không vẽ bảng policy giả. Dọn temporary draft guardrails qua job cleanup dù job fail/cancel.
- [ ] Run tool/round-trip tests và browser refresh/download checks; commit `feat: connect guardrail authoring tools to real resources`.

### T09 — Validation/evaluation jobs bền và datasets

**Files:** Create `backend/src/secure/jobs.py`, `secure/validation.py`, `secure/worker.py`, `frontend/src/api/secureJobs.ts`; modify `api/routes/secure_validation.py`, `GuardrailTestSuite.tsx`, `GroundingThresholdTuner.tsx`; extend `infrastructure/aws-backend/generate.py` cho operations table/SQS/DLQ/Lambda/EventBridge.

**Interfaces:** `submit_job(actor, kind, target_version, payload_ref, idempotency_key) -> Job`; `execute_job(job_id) -> JobResult`; POST `/secure/validation-runs` → 202; GET `/secure/jobs/{id}` và `/secure/validation-runs/{id}`. Dataset reference có ID/version/labels origin; Langfuse score ghi actual result, không tự coi LLM judge là ground truth.

- [ ] Viết `test_secure_validation_jobs.py`: 202 trong 2s; refresh còn kết quả; retry message không invoke/cộng score đôi; cancel, timeout, partial results và DLQ có trạng thái đúng.
- [ ] Add queue/worker resources theo global constraints, least-privilege per source/bucket/prefix; no VPC dependency nếu API public có authenticated project access; payload lưu S3 encrypted reference thay SQS raw prompts.
- [ ] Implement real test runner bound model/key/guardrail/dataset; distinguish offline labeled tests, live traffic và model-judge evaluations. Budget/case-count bound mỗi job và actor attribution.
- [ ] Chạy benign/blocked/anonymized corpus thực; lưu target version, assessments summary, token/cost/latency và run timestamps; unavailable labels không sinh FPR. Kiểm tra replay/cancel không để orphan.
- [ ] Run job/worker/IaC checks và canary; commit `feat: persist real Secure validation and evaluation runs`.

### T10 — Metrics, feed, audit và coverage có provenance

**Files:** Create `backend/src/api/routes/secure_observability.py`; extend `secure/telemetry.py`; modify active Guardrail observability panels và `policies/PolicyObservability.tsx`; reuse `govern_guardrails_service.py`, `govern_guardrail_efficacy_service.py`, `govern_audit_service.py`, `frontend/src/components/govern/useGuardrailMetrics.ts` khi scope/contracts đúng.

**Interfaces:** GET `/secure/integrations/{id}/metrics?from=&to=`, `/events?cursor=`, `/coverage`; `summarize_secure_events(events, window, include_tests=False) -> SourceResult`. Audit change events và inference requests có event_type khác nhau; không dùng spend logs thay cho audit thay config.

- [ ] Viết `test_secure_telemetry_reconciliation.py`: 10 known logical requests + retries/chunks/traces tính đúng 10; timezone/window boundaries, duplicate pages, source partial, unknown cost và test-exclusion đúng; không average p95 từ những p95 khác.
- [ ] Map source mỗi widget: spend/token LiteLLM, trace/evals Langfuse, actual Bedrock/AgentCore counters CloudWatch, CK mutations audit. Coverage denominator là resources/routes đã inventory, có configured/effective/verified states.
- [ ] Implement paginated adapters, bounded query deadlines, last-success cache tagged stale, fetched_at/lag và per-source completeness. Recent feed poll 15s, dedup cursor, no synthetic heartbeat event giả như traffic.
- [ ] Wire actual audit rows/ack links theo permissions; redact provider raw text và identity fields theo role; không log toàn bộ assessment chứa prompt.
- [ ] Compare canary counters với nguồn, browser disconnected/403/empty/partial scenarios; commit `feat: show measured Secure telemetry and coverage`.

### T11 — Policy/Cedar thật trên đúng target

**Files:** Modify `backend/src/api/routes/policies.py`, `services/policy_service.py`, `frontend/src/components/policies/{PolicyEngineList,PolicyPlayground,PolicyTools,PolicyAuditLog,PolicyCreateFlow,PolicyBuilder}.tsx`; new `backend/tests/test_secure_policy_runtime.py` và canary IaC `infrastructure/aws-backend/secure-canary/`.

**Interfaces:** Existing `/policies/engines/{id}/preflight` + attach/set-mode phải trả observed engine ARN/mode/schema. New real test job nhận target gateway + action/resource/context, không substring decisions. Reject unsupported visual rules on selected target bằng 422.

- [ ] Viết tests wrong-engine attach/mode, schema-invalid Cedar, missing context, stale mode và LOG_ONLY không mang nhãn enforced; bỏ optimistic ENFORCE trên UI.
- [ ] Dùng đúng selected gateway ARN/schema trong authoring; thay IGNORE_ALL_FINDINGS bằng validation có actionable diagnostics; hợp nhất attach logic khi create engine và attach sau create. Policy documents/revisions/import/export từ real selected engine.
- [ ] Tạo canary AgentCore gateway với harmless test tool; preflight/LOG_ONLY → observed decision → approved ENFORCE. Chứng minh actual allowed và denied tool call, không chỉ local evaluation hoặc engine status.
- [ ] Wire observability/audit tới actual spans; inference-only LiteLLM policies hiển thị đúng loại enforcement, không áp nhãn Cedar cho toàn bộ request model. Missing engine hiện empty; failed list hiện unavailable.
- [ ] Run policy regression/canary/rollback-to-safe-mode test, IAM restrict UpdateGateway, commit `feat: verify Secure policy enforcement on AgentCore`.

### T12 — Identity federation thật và mapping an toàn

**Files:** Modify `backend/src/api/routes/identity_providers.py`, `core/rbac.py`, frontend `components/identity/{IdentityLanding.tsx,api.ts}`, `SignIn.tsx`; create `backend/src/secure/identity.py` cho Cognito reconciliation; extend approved runtime IAM và approval action coverage.

**Interfaces:** `reconcile_identity_provider(actor, provider_id, revision) -> Job`; public provider status `registered/pending_approval/provisioning/verified/error`; login options chỉ dùng provider đã effective. `client_secret` write-only chuyển thành secret reference, claim→role mapping là cấu hình admin-reviewed.

- [ ] Viết `test_secure_identity_federation.py`: discovery success chưa verified; failed reconcile không bật login; secret absent responses; invalid issuer/audience/redirect hoặc unmapped group không tăng role.
- [ ] Reconcile provider + app client + configured attribute/group mappings qua Cognito APIs; login giữ Cognito JWT verification, không thêm cơ chế accept arbitrary external JWT từ registry.
- [ ] Controlled OIDC E2E: login group viewer/operator/admin, unknown group, disabled IdP và group removal. Giữ local Cognito admin break-glass có audit; không reset admin thật.
- [ ] Enterprise activation phụ thuộc owner cung cấp issuer/client ID/secret ARN/mapping/redirect approvals. Record blocked nếu chưa có; không chốt production enterprise login bằng một discovery request.
- [ ] Run federation/approval tests, browser login matrix và commit `feat: reconcile Secure identity providers with Cognito`.

### T13 — Alerts thực và delivery có bằng chứng

**Files:** Create `backend/src/secure/alerts.py`, `api/routes/secure_alerts.py`; extend operations table/worker/scheduler; modify `GuardrailAlerting.tsx`, `PolicyObservability.tsx`; IaC CloudWatch/SNS/SQS destination theo rule.

**Interfaces:** `evaluate_alerts(binding_id, window) -> list[AlertTransition]`; rule CRUD `/secure/alert-rules`; GET `/secure/alerts`; approved POST `/secure/alerts/{id}/ack`; outbox receipt includes attempted/delivered/failed, retries, actual destination reference.

- [ ] Viết `test_secure_alert_delivery.py`: known measured threshold triggers once; no-data/unavailable không thành zero/resolved; ack survives refresh; cooldown/dedup/retry không spam.
- [ ] Persist rules/state/outbox; input từ T10, scheduler 60s; add conditions service unhealthy, trace export failure, blocked-rate threshold (có minimum sample count), key budget threshold và approval expiry.
- [ ] Test receiver bằng SQS: một real event, một delivery receipt, retry failure và recovery; không gửi đến email/Slack người dùng chưa cấu hình.
- [ ] Show actual measured/delivery time; browser không chỉ dismiss local row. SNS email chưa confirmed hiện pending destination và không báo delivered.
- [ ] Run source/outbox/delivery tests, commit `feat: deliver measured Secure alerts`.

### T14 — Reports/downloads thật từ evidence snapshot

**Files:** Create `backend/src/secure/reports.py`, `api/routes/secure_reports.py`; modify `GuardrailComplianceReports.tsx`, Policy tools export; reuse existing Govern evidence/export builders sau kiểm tra scope; add reviewed pinned PDF renderer dependency nếu output PDF hiện có cần.

**Interfaces:** POST `/secure/reports` → Job; `build_report(snapshot: EvidenceSnapshot, format: json|csv|pdf) -> ReportArtifact`; GET `/secure/reports/{id}/download` authorized short-lived S3 URL, expiry 15 phút. Objects có source window/config revision/completeness/test labels và SHA checksum để kiểm tra tính toàn vẹn chức năng.

- [ ] Viết `test_secure_report_evidence.py`: selected integration/version/window đúng; pagination completeness/missing source có trong report; renderer không biến missing evidence thành compliant.
- [ ] Build immutable snapshot từ T09/T10/T11/CK audit, render JSON/CSV/PDF và lưu S3 encrypted; no generated filenames báo thành công trước file tồn tại.
- [ ] Test report job idempotency và browser actual download/open/parse; khác actor không lấy được download của report ngoài scope; link expired bị từ chối; no secret/raw PII.
- [ ] Retention lifecycle theo cấu hình spec sau owner duyệt migration; historical audit không bị xóa theo trace retention một cách vô tình.
- [ ] Run renderer/download tests, commit `feat: export real Secure evidence reports`.

### T15 — Release ledger, canary thứ hai và rollback

**Files:** Create `backend/scripts/secure_acceptance.py`, `frontend/e2e/secure-production.spec.ts`, `docs/secure-production-runbook.md`; update `infrastructure/aws-backend/deployment.json`, README và build metadata sau release được xác minh.

**Interfaces:** Sanitized acceptance ledger cho từng ID SEC/DATA/BIND/POL/IDP và từng mounted panel: `passed`, `blocked(reason)`, `failed(evidence_ref)`; không đưa secret vào artifact. Rollback nhận last safe app/config revision, không khôi phục lỗ hổng P0/mock UI.

- [ ] Re-inventory source + AWS; run full mounted-route inventory against ledger. Block “all Secure complete” nếu còn panel simulation/unsupported dependency chưa được công bố.
- [ ] Canary pilot: RBAC + key/model/budget/RPM + allow/block/anonymize + stream/cache/abort + trace privacy/correlation + validation/report/alert + approval races. Dùng real API outcomes; cost budget là giới hạn canary key, không giả cap mọi AWS cost.
- [ ] Chạy same gateway tests với gateway thứ hai qua explicit selector, giữ các keys/client configs hiện hữu. AgentCore/OIDC capability tests dùng controlled resources; không tự đổi client Claude Code/Codex/Kiro trên máy user.
- [ ] Drill wrong secret, upstream timeout, partial pagination, Langfuse outage và config rollback; verify no raw content release, no policy bypass và honest UI trạng thái thiếu dữ liệu.
- [ ] Review resource/IAM/cost diff, actual image digests/config revisions, deploy theo staged gates, clean canary resources/users/keys; cập nhật metadata chỉ sau observed health + acceptance. Commit `docs: record verified Secure rollout and recovery`.

## Execution commands và review gates

- Backend targeted: từ `backend/`, `python -m pytest tests/test_secure_*.py -q`; dùng container release hoặc dependencies đúng requirements. Existing guardrail regression: `python -m pytest tests/test_guardrail_bedrock_param_limits.py -q`.
- Frontend: từ `frontend/`, chạy targeted Vitest tests theo package scripts, `npm run build`, rồi Playwright với Chrome đã cài. Kiểm tra script names trước khi invoke; không sửa package scripts chỉ để che check lỗi.
- IaC: generate templates, `cfn-lint` generated stacks, Terraform validate/plan cho template thay đổi; review IAM/resource diff. Mock không được chấp nhận là bằng chứng E2E AWS.
- Live canary cần flag opt-in, đúng deployment IDs/region, scoped test principals/keys, capped case count và cleanup ledger. Không chạy mutation acceptance dưới user thật.
- Mỗi mốc: nguồn dữ liệu + config desired/observed + IAM diff + actual canary evidence + known blocked list + rollback path. Một task chưa có dependency thì ở trạng thái blocked, không lấp bằng số mẫu.

## Quyết định đề xuất để duyệt

1. Duyệt roadmap toàn bộ Secure, thực hiện theo các release P0→P5, review riêng sau mỗi mốc.
2. OSS-first CK UI/BFF, dùng LiteLLM/Langfuse hiện có; không mua license hoặc dựng lại hạ tầng nền tự động.
3. Pilot Nova Micro là canary; gateway thứ hai giữ nguyên tới khi canary pass; giữ metadata-only tracing mặc định.
4. Thực thi chính bởi main agent, tối đa 1 agent review ở các gate. Enterprise IdP activation chờ cấu hình từ owner.

Đây là proposal có thể review. User duyệt scope/thứ tự trước khi bắt đầu T01/P0, theo yêu cầu review/plan trước của user.
