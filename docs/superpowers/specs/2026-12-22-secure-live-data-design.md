# Secure production: review và thiết kế tích hợp thật

**Trạng thái:** Đề xuất để duyệt; lượt này chỉ review, đọc AWS và viết tài liệu.
**Ngày kiểm tra:** 2026-12-22, account triển khai hiện tại, `us-east-1`.
**Phạm vi:** toàn bộ route `/secure/*`: LLM Gateway, Guardrails, Identity, Policy, Approval Policies. Chỉ sửa phần Operate/approval và deployment cần thiết để Secure thực sự có hiệu lực. Không mở rộng sang tái thiết kế Plan/Build/Govern hoặc đổi thương hiệu.
**Review:** agent chính + đúng 1 agent GPT-6.2 Sol / high, review độc lập source; không thử leo quyền trên production.

## 1. Mục tiêu và nguyên tắc nghiệm thu

Mọi con số, sự kiện và kết quả kiểm tra trên Secure production phải có nguồn đo thực; mọi tuyên bố “enforced” phải có cấu hình hiệu lực và bài kiểm chứng trên đúng đường đi của request. Cấu hình được lưu thành công không chứng minh enforcement. Health 200 không chứng minh có trace, policy, hay quyền truy cập đúng.

1. Không đóng gói fixture telemetry, random KPI, timer-generated results hoặc demo audit vào các route Secure production. Giữ template chính sách và ví dụ đầu vào với nhãn rõ ràng; ví dụ không tự sinh kết quả.
2. API trả sáu trạng thái phân biệt: `live`, `empty`, `not_configured`, `unavailable`, `partial`, `stale`. Số 0 chỉ xuất hiện sau phép đọc thành công thực sự đo được 0; lỗi upstream trả dữ liệu `null`/partial cùng nguyên nhân đã làm sạch.
3. Browser không nhận master key LiteLLM, Langfuse secret key, client secret OIDC hoặc shared vendor-admin session. VIEWER không có quyền ghi. Actor lấy từ JWT đã xác minh, không lấy từ header tùy ý.
4. Secret mới đi bằng ARN/reference. Không lưu raw secret trong business rows DynamoDB, source archive, JSON gửi browser hay log. Terraform state hiện có có thể chứa secret: mã hóa, giới hạn IAM và coi là sensitive; không tuyên bố đã loại mọi bản sao chỉ bằng việc đổi UI.
5. Không chọn gateway bằng phần tử đầu tiên của scan. Người dùng chọn gateway cụ thể; mọi query/command mang `gateway_id`, region và binding version.
6. Guardrail production dùng version số đã publish. `DRAFT` chỉ được dùng trong kiểm tra có nhãn `is_test=true`, không thay cấu hình production ngầm.
7. Request inference bắt buộc dùng virtual key có phạm vi, hạn dùng, model allowlist và budget. Không tự fallback master key trong Playground.
8. Policy có ba đích rõ: inference → LiteLLM; tool access → AgentCore/Cedar; platform operation → CK Approval. Một đích hoạt động không chứng minh hai đích còn lại đã được bảo vệ.
9. Policy deny, không đọc được policy, thiếu quorum hoặc approval hết hạn phải chặn protected operation trước side effect. Chỉ được ghi intent/audit/pending record khi chờ duyệt; chưa upload archive, provisioning, chạy SFN hay cấp key có hiệu lực.
10. Một operation chỉ được chạy một lần sau đủ phiếu từ các principal khác nhau; không tự phê duyệt yêu cầu của mình.
11. Langfuse là nguồn trace/evaluation; LiteLLM là nguồn usage/budget; CloudWatch là nguồn service/Bedrock/AgentCore telemetry; CK audit là nguồn thay đổi cấu hình và approval. Không cộng đôi cùng request từ các nguồn.
12. Metadata-only tracing là mặc định. Raw prompt/response không đi vào trace, spend log hoặc audit theo mặc định. Nội dung đã mask chỉ bật theo project có cấu hình được duyệt; không coi masking sau ingestion là đủ.
13. GET không tự tạo/sửa resource. Discovery/reconcile là command riêng, có RBAC/audit/idempotency.
14. Trace và metric luôn ghi thời điểm dữ liệu, cửa sổ truy vấn, nguồn, scope và phần thiếu. UI không dùng nhãn realtime cho poll hoặc nguồn có độ trễ.
15. Mọi thay đổi config có revision, previous revision, rollout state và reconcile từ runtime. SSM được cập nhật chưa có nghĩa task mới đã nạp config.
16. Không phụ thuộc tính năng Enterprise khi chưa có license. CK cung cấp RBAC, audit và các màn hình nghiệp vụ qua backend API; vendor admin console là luồng quản trị riêng có xác thực cá nhân.
17. Hạng mục cần quyền AWS, service availability, IdP doanh nghiệp hoặc license chưa có phải ghi `blocked/not_configured` cùng dependency và người xử lý. Không tính hạng mục đó là đã hoàn thành.
18. Giữ dark mode, sidebar preferences, endpoint/key đang dùng và dữ liệu đã tạo; không xóa hoặc gộp 2 gateway trong đợt làm Secure.

## 2. Baseline đã đo được

Bản công khai dùng alias cho endpoint/deployment ID; đây không phải giá trị để copy
trực tiếp vào AWS. Re-inventory để resolve binding thực khi implementation.

| Resource | Trạng thái quan sát | Ý nghĩa |
|---|---|---|
| Langfuse `https://langfuse.example.com` | Public health 200, version `4.79.0`; ECS web/worker mỗi loại 2 task | Dùng instance đang có, không deploy thêm Langfuse chỉ để nối telemetry |
| Pilot gateway `PILOT_DEPLOYMENT_ID` | Health 200; `https://pilot-gateway.example.com`; Nova Micro; LiteLLM `v1.106.6` | Canary đầu tiên; có root outputs cluster/service và quyền IAM CK hiện tại |
| Gateway `GATEWAY_DEPLOYMENT_ID` | Health 200; `https://gateway.example.com`; cấu hình 6 model/profile | Giữ traffic hiện tại; thêm binding riêng. Output cũ thiếu cluster/service; IAM hiện tại chỉ khớp secret `ck-gw-*` |
| Cả hai SSM config | Không có guardrail; không có success/failure callback Langfuse | Chưa có liên kết enforcement/tracing dù cả ba dịch vụ đang chạy |
| Guardrails | Lần kiểm tra ngay trước review có 1 resource `READY` | Danh sách thật; không suy ra toàn bộ traffic đã được bảo vệ |
| AgentCore policy engines | Danh sách rỗng ở `us-east-1` tại lần kiểm tra trước review | Cần canary engine + gateway/tool để chứng minh enforcement |
| Identity providers ngoài Cognito | 0 registered; Cognito đang dùng cho platform | Chưa thể tuyên bố enterprise federation đã tích hợp |
| Approval Policies | 9 record active, `source=ava-bootstrap` | Preset được lưu thật; phạm vi enforcement phải kiểm tra theo từng route |

Các counts là snapshot, phải đọc lại trước implementation. Không lưu key hoặc admin password trong tài liệu này.

## 3. Findings theo mức ưu tiên

### P0 — cần làm trước khi mở thêm truy cập

- **SEC-01: dùng chung vendor admin session.** `backend/src/api/routes/fsi_sso.py:31,48` cho VIEWER+ lấy handoff không có app audience/role. `templates/llm-gateway/iac/terraform/modules/litellm/cf_auth.js.tftpl:20,141` cấp session `proxy_admin`, chứa master key và browser đọc được. Langfuse edge cũng có shared-admin auto-login (`foundation-stack/.../lambda_edge.tf:1`, `lambda_auto_login.js:256`). Đây là finding từ source, không phải kết luận đã có xâm nhập.
- **SEC-02: approval đến sau side effect.** `backend/src/api/routes/deployments.py:317,492,529,549` có nhánh tiếp tục khi evaluator lỗi, và packaging/execution xảy ra trước pending request. Approval voting có thiếu kiểm tra quorum/role và cập nhật đồng thời (`approval_requests.py:369,430,522,649`). Chỉ sửa engine evaluator sẽ không đủ.
- **SEC-03: đường đi secret.** Raw params được đưa vào DynamoDB/source tfvars (`deployment_service.py:108,149`, `s3_delivery_service.py:51`); Identity registry lưu confidential secret (`identity_providers.py:404,419`). Playground dùng master khi bỏ trống virtual key (`llm_gateway.py:1179`).

### P1 — dữ liệu và trạng thái gây hiểu nhầm

- **DATA-01: mounted mock screens.** `Guardrails.tsx:203–222,256–285` mount Metrics, Feed, Alerting, Validation, Reports, Audit và Tools có fixture/timer; `Policy.tsx:130–133` mount observability/playground/tools mô phỏng. Coverage guardrail và Policy Audit đã có API thật: giữ và chuẩn hóa, không thay ngược bằng fixture.
- **DATA-02: số 0 và trạng thái giả khi upstream lỗi.** `llm_gateway.py:309,359,390,907` có auto-registration khi GET, stub và empty/zero fallback. Legacy `guardrail_service.py:782` có thể biến lỗi CloudWatch thành metric thiếu/0.
- **BIND-01: không có integration binding thực.** Form gateway mới gửi host Langfuse; module yêu cầu host + cả hai secret ARN mới bật callback. Cả 2 runtime config hiện chưa bật. UI chọn first deployed gateway không ổn định (`LLMGateway.tsx:52,90`).
- **POL-01: mode và quyết định không phải trạng thái đo được.** `PolicyEngineList.tsx:92` gán ENFORCE sau attach nhưng backend mặc định LOG_ONLY; preflight có sẵn chưa dùng. Authoring có `IGNORE_ALL_FINDINGS` và target ARN global (`policy_service.py:400–427,630`). Local `evaluate` không thay cho một tool call được AgentCore quyết định.
- **IDP-01: registry khác federation.** CRUD/discovery thật nhưng role verifier vẫn đọc Cognito groups. Provider đăng ký xong chưa tự biến thành login flow Cognito đã reconcile.

### P2 — hoàn tất khả năng vận hành

- Guardrail history/compare/import-export/reasoning/topics/grounding phải dùng phiên bản và kết quả thật; regex local được giữ với nhãn authoring tool.
- Validation/evaluation phải có job, dataset/version, label nguồn và kết quả lưu được. Không hiển thị false-positive rate, precision/recall hoặc confidence khi chưa có ground truth/assessment tương ứng.
- Alerts cần rule, actual evaluation, state transition, delivery receipt/retry; report cần nội dung evidence và file thật, không timer và toast.

## 4. Quyết định kiến trúc

**Chọn CK Secure UI + backend adapters với OSS-first.** Không lấy iframe vendor-admin làm UI dùng chung. Không viết lại LiteLLM router/budget engine hay Langfuse trace store.

| Vai trò | Nguồn chịu trách nhiệm | CK bổ sung |
|---|---|---|
| Model routing, key, team, model access, budget, RPM/TPM | LiteLLM | RBAC, approval, mapping principal/use case → key, lifecycle và scoped UI |
| Nội dung input/output, PII, denied topics, grounding | Bedrock Guardrails qua LiteLLM | Version binding, mandatory application, real playground và test evidence |
| LLM trace, token/cost/latency observation, evaluation score | Langfuse `4.79.0` | Project/gateway scope, redaction, trace correlation, UI deep link theo quyền |
| Quyền gọi tool | AgentCore Gateway + Cedar engine | Actual target schema, preflight, attachment/mode reconcile, canary evidence |
| Quyền thay đổi platform | Cognito + CK approval engine | Per-operation authorization, quorum, expiry, idempotent execution và audit |
| Config change/audit và async job | CK stores + SQS/Lambda + S3 | Durable intent, job state, retry/DLQ, report/download, notification outbox |

Inference flow: client có virtual key → LiteLLM bắt buộc policy/guardrail theo key và gateway → Bedrock → kiểm tra output trước khi phát nội dung nếu policy yêu cầu → client. LiteLLM/CK gửi telemetry metadata đã làm sạch sang Langfuse. BFF không được là lớp enforcement duy nhất vì client local gọi trực tiếp LiteLLM.

Tool flow: agent → AgentCore Gateway đã attach engine → Cedar decision → tool. Không gắn nhãn “Cedar enforced” cho inference route không chạy qua gateway này.

Control flow: Cognito principal → CK authorization/approval → durable intent → approved single-use execution → provider adapter → reconciliation → CK audit. Langfuse nằm ngoài đường quyết định có được phép hay không.

### Backend và hợp đồng dữ liệu

Giữ `/api/v1/llm-gateway`, `/guardrails`, `/policies`, `/identity-providers`, `/approval-policies` cho commands hiện có, sửa semantics/RBAC tại đó. Thêm `/api/v1/secure` làm read facade, integration registry và job API. Không mount router legacy `api/routes/litellm.py` dưới `/gateway` chỉ vì có code assignment: hiện chưa mount và không có runtime consumer.

`SourceResult[T]`:

```text
state: live | empty | not_configured | unavailable | partial | stale
data: T | null
source: {system, gateway_id?, project_id?, region, window_start?, window_end?,
         fetched_at, last_success_at?, expected_delay_s?, complete, reason?}
next_cursor?: string
```

`IntegrationBinding` có `id, gateway_id, gateway_endpoint, region, cluster_arn, service_arn, config_parameter_arn, master_secret_arn, langfuse_endpoint, langfuse_project_id, langfuse_secret_arn, guardrail_bindings[], capabilities, desired_revision, observed_revision, rollout_state`. API chỉ trả sanitized view theo role; secret reference chỉ hiện với admin cần dùng, không có value.

`guardrail_bindings[]`: `scope(global|team|key), scope_id, guardrail_id, numeric_version, mode(enforce|observe), input_enabled, output_enabled, revision`. Mapping do server quản lý; client không được bỏ policy bằng `guardrails: []`, tắt callback, giả metadata hoặc đổi team/use case trong body.

`SecureEvent`: `id, event_type, occurred_at, integration_id, request_id, litellm_call_id?, langfuse_trace_id?, actor_sub, team_id?, use_case_id?, model?, policy_id?, guardrail_id?, guardrail_version?, outcome, is_test, source, observed_at`. Không lưu raw bearer token, master key, nguyên văn prompt/response.

`Job`: `id, kind, integration_id, target_version, requested_by, state(queued|running|succeeded|failed|cancelled), started_at?, finished_at?, result_ref?, failure_code?, idempotency_key`.

New stores: `SECURE_INTEGRATIONS_TABLE_NAME` cho binding và `SECURE_OPERATIONS_TABLE_NAME` cho jobs/revisions/alerts/outbox. Reuse CK audit service, không biến trace store thành command audit. Audit ứng dụng là append-only ở đường ghi được hỗ trợ; không gọi nó WORM/compliance-certified.

Async: SQS + DLQ và Lambda Python 3.12, timeout 300s, reserved concurrency 2, message batch 1; EventBridge 60s để refresh event/alert; không chạy job dài trong GET hoặc FastAPI background task không bền. Job chia nhỏ khi vượt giới hạn. API 202 trong 2s cho queued work. CK UI poll event feed 15s, label “Cập nhật mỗi 15 giây”; chưa dùng SSE để không lệ thuộc giới hạn HTTP API 30s hiện tại.

### LiteLLM, Langfuse và tính riêng tư

- Tái dùng bootstrap project Langfuse đang tồn tại và seed API key trong Secrets Manager; không tự tạo project bằng browser-admin/tRPC. Giai đoạn đầu tách gateway bằng server-controlled metadata; project riêng cần API quản trị chính thức/capability được xác minh.
- Canary trên LiteLLM `v1.106.6`, cấu hình `langfuse_otel`, secret injection và Langfuse v4 Metrics/Observations API. Chạy contract probe bằng đúng image trước khi bật. Không copy giả định từ latest docs sang runtime; upgrade phiên bản là thay đổi riêng được review.
- Metadata-only: cấu hình chặn nội dung trước callback, bao gồm `turn_off_message_logging` và bộ lọc attribute; không dựa riêng một cờ OTel chưa được kiểm chứng trên image pin. Log pipeline cũng loại Authorization/PII. Từ chối override header/body làm tắt telemetry bắt buộc.
- Correlation do gateway sinh; giữ mapping với provider/Langfuse IDs. Retries ghi attempt riêng và có parent; usage không cộng đôi stream chunks hoặc cùng request từ LiteLLM + Langfuse.
- Langfuse outage không bỏ qua guardrail/authorization. Ghi exporter failure/drop counter, retry có giới hạn và đánh dấu telemetry `unavailable/partial`; không hứa không mất trace khi bộ đệm đã hết. Protected audit/approval persist thất bại thì từ chối command nhạy cảm.
- Default retention đề xuất 30 ngày cho trace, 90 ngày cho CK events/alerts/report objects; có cấu hình, xác minh license và export/delete job thực sự. Không tự sửa dữ liệu lịch sử khi chưa duyệt retention migration.
- Native per-key guardrail và streaming phải qua capability test. Ưu tiên built-in Bedrock `pre_call` + `post_call`, bắt buộc cấu hình server-side; strict output mode buffer đến khi đánh giá xong. Nếu pinned native integration không đáp ứng, bổ sung hook nhỏ trong gateway để áp cùng binding; chưa đạt test thì không báo enforcement ready. Không giữ path client-bypass làm “fallback”.
- Input block phải ngăn invocation; output block/anonymize phải kiểm chứng không phát raw text sớm qua stream/cache. Cache phân vùng theo effective policy version hoặc tắt cache khi chưa chứng minh; changing binding phải vô hiệu hóa cache cũ.

## 5. Inventory màn hình và đích thay thế

| Màn hình | Đích thực thi/nguồn dữ liệu | Tiêu chí hoàn thành |
|---|---|---|
| Gateway overview/config | Binding + read runtime health/config revision | Chọn cả 2 gateway độc lập, show desired/observed revision, lỗi đọc không thành No Server |
| Models/keys/team/budget/spend | LiteLLM supported admin APIs qua BFF | Create/revoke/rotate/expiry, masked key list, model allowlist, budget và rate-limit kiểm chứng |
| Guardrails My/Create | Bedrock + store đã có | Retry, publish numeric version, CRUD full replacement không làm mất cấu hình ngoài model |
| Guardrail Playground/Live Preview | Real ApplyGuardrail; gateway end-to-end mode riêng | Chọn resource/version/direction; action/assessments thật; label standalone test khác inference enforcement |
| Guardrail metrics/feed/audit/coverage | Bedrock CloudWatch + LiteLLM request events + Langfuse + CK audit; reuse Govern adapters | Nguồn/timestamp/scope, no fabricated confidence, test traffic tách riêng, coverage có denominator rõ |
| Guardrail version/compare/import/export | Bedrock version snapshots + validated CK revision | Lịch sử trước khi bật snapshot chỉ là versions đọc được, không dựng lịch sử tác giả; import dry-run rồi apply thật |
| Topics/regex/grounding/reasoning | Local authoring + actual Bedrock tests/capabilities | Regex ghi rõ local; mọi score/result từ API hoặc labeled dataset. AR build/validate có job và capability state |
| Validation suite | Dataset labels + Lambda jobs gọi Bedrock/LiteLLM | Results persisted, refresh còn, reproduce version/model/dataset; FPR chỉ khi có nhãn phù hợp |
| Alerts | Rules persisted + measured events + outbox + SNS/SQS delivery | Rule CRUD, firing/resolved, ack persisted, delivery status, dedup/cooldown/retry thật |
| Compliance reports | Selected evidence snapshot → S3 JSON/CSV/PDF | File download thật, window/version/source/test sample size và missing data; không tự chứng nhận tuân thủ |
| Policy engine/mode | AgentCore engine + real gateway schema/preflight | LOG_ONLY/ENFORCE lấy từ AWS, engine/gateway ownership đúng, allow/deny đi qua tool thật |
| Policy playground/tools/audit | Real selected target + actual Cedar docs + AgentCore spans | Không substring evaluator/random suite; revision/import/export actual; nguồn `aws/spans` có liveness |
| Identity | Cognito federation + secret reference + reconciler | Discovery không đủ: app-client/provider mapping và login theo groups kiểm chứng; chưa có IdP hiện not_configured |
| Approval | CK engine + durable single-use execution | Role/quorum/expiry/deny/races có test; không provisioning trước approval, simulation không ghi production |

Alert đầu tiên chỉ gửi đến destination đã cấu hình và được phê duyệt. Test delivery dùng SQS receiver, không tự gửi email/Slack bên ngoài.

## 6. Trình tự phát hành và ước lượng

| Mốc | Phạm vi | Effort dự kiến | Gate |
|---|---|---|---|
| P0 | Remove fabricated production surfaces + khóa shared-admin handoff, thay đường secret, chặn side effect trước approval | 2–4 ngày kỹ sư | Không còn secret trong browser; pending/deny không chạy SFN; fake KPI không còn |
| P1 | Registry 2 gateway, BFF adapters, Langfuse OTEL và virtual-key lifecycle | 2–4 ngày | Một canary request có key scope, usage và correlated trace metadata thật |
| P2 | Guardrail binding/enforcement, playground, tools và validation jobs | 3–5 ngày | Allowed/blocked/anonymized, stream/cache/outage đều đúng, không bypass bằng client body |
| P3 | Metrics/feed/coverage, alerts/audit/report downloads | 2–4 ngày | Counters khớp request corpus, alert delivery thật, report tái tạo được |
| P4 | Policy/Cedar, Identity federation, hoàn thiện Approval trên các command Secure | 4–6 ngày | Real tool allow/deny, login theo group, quorum/expiry/races đúng |
| P5 | Canary thứ hai, hồi quy, rollout/rollback và tài liệu | 1–2 ngày | Hai gateway độc lập và các route Secure đều có nguồn thật/explicit capability state |

Tổng planning range: **14–25 ngày kỹ sư**, không phải cam kết thời gian hoàn tất của agent. Bao gồm repair các luồng hiện có; chưa gồm chờ quyền IdP/licensing hoặc provider outage. Có thể review/ship từng mốc độc lập. Đề xuất duyệt roadmap đầy đủ, bắt đầu P0, nghiệm thu P1/P2 trước khi gọi hệ thống đã có bảo vệ và trace end-to-end.

## 7. Rollout, rollback và chi phí

1. Đọc lại inventory, backup config/revision và snapshot metadata, lập IAM diff từ ARN thực tế. Không reset admin user/key đang dùng.
2. Ship honesty/RBAC trước. Chặn shared-admin handoff cả UI lẫn edge; ngừng cấp session cũ. Sau cutoff, rotate master/shared vendor-admin secrets qua quy trình phối hợp; giữ nguyên `LITELLM_SALT_KEY`, key records và database. Nếu vendor cần migrate re-encrypted config, qua canary và backup trước.
3. Chọn pilot Nova Micro làm canary; key riêng có budget $1/7 ngày, 10 RPM, 20k TPM, expiry. Không đổi client mặc định của user hoặc gateway thứ hai.
4. Publish config revision, drain/roll service, đọc observed revision và chạy acceptance matrix. Chỉ chuyển gateway thứ hai sau khi canary pass. Không tự retire gateway nào.
5. Rollback app/config revision về bản compatible, giữ data migrations additive; **không khôi phục shared-admin handoff, raw secrets, mock dashboards hoặc đường bypass approval**. Nếu code cũ không giữ các giới hạn này thì disable capability và dùng bản sửa, không rollback bất chấp.
6. Dependency outage phải có UI explicit; guardrail/policy outage chặn protected traffic. Langfuse outage chỉ làm mất khả năng quan sát theo counter đã báo, không tự tắt policy.
7. Reuse 2 gateway và Langfuse hiện có. Bổ sung 2 DynamoDB tables, SQS/DLQ, Lambda job/scheduler, S3 export prefix, CloudWatch alarms/SNS topic nếu cần, và AgentCore canary resource để test. Mọi lượng log/storage/ApplyGuardrail/evaluation đều có chi phí; budget virtual key không cap infrastructure/guardrail/eval. Báo resource diff và dự toán theo region trước bước provision của implementation.

## 8. Acceptance cuối và điều kiện còn thiếu

- User canary corpus: allowed, blocked input, blocked output, PII anonymization, model denied, expired/revoked key, rate limit và budget exceeded. Mỗi case có request ID, effective config version, actual provider status, audit và trace khi exporter available.
- Streaming strict output: không có raw blocked output/PII đi trước verdict; measure first-token và total latency. Cache-hit sau đổi guardrail không dùng verdict của version cũ.
- Count reconciliation: request có cùng ID từ nhiều nguồn tính một lần; retries/tests/chunks có cách đếm rõ. Eventual consistency có expected delay; thiếu trace là gap, không phải zero errors.
- Faults: wrong secret, 401/403/429/5xx, timeout, empty success, missing binding, stale cache, partial pagination, queued job retry, DLQ, source clock/timezone và viewer/admin boundary.
- Approval: requestor không approve; hai principal riêng cho quorum=2; concurrent approve/deny/expiry chỉ một final transition, đúng resource/config revision; pending deploy không có S3/SFN/provisioning side effect.
- Identity: kiểm thử OIDC provider kiểm soát được + Cognito mapping; cấu hình Entra/Okta thật cần issuer/client ID/secret ARN/group mapping/redirect được owner cấp. Không tạo thay thông tin này hoặc claim có SSO enterprise khi chưa login được.
- Policy: canary AgentCore gateway + harmless test tool; observed allow/deny trong ENFORCE và record-only trong LOG_ONLY; rejected invalid schema/wrong engine; policy read failure không trở thành allow.
- Tất cả tools/alerts/reports còn lại hoặc đã có test thật, hoặc hiện blocked dependency được ghi rõ trong completion ledger; không báo “toàn bộ đã xong” khi còn mục blocked.

## 9. Nguồn chính thức và compatibility

- [LiteLLM guardrails: binding, default-on, startup validation](https://docs.litellm.ai/docs/proxy/guardrails/quick_start). Kiểm chứng semantics bằng image pin thay vì giả định cấu hình latest luôn được hỗ trợ.
- [LiteLLM OpenTelemetry/Langfuse](https://docs.litellm.ai/docs/observability/langfuse_otel_integration). Content capture/export behavior phải được test trên runtime pin.
- [Langfuse Metrics API](https://langfuse.com/docs/metrics/features/metrics-api): v2 cho self-hosted v4+, phù hợp version 4.79.0 đã đo; không ép API v2 vào v3.
- [Langfuse data masking](https://langfuse.com/docs/observability/features/masking): mask trước export; API/SDK version có khác nhau.
- [LiteLLM Enterprise boundaries](https://docs.litellm.ai/docs/enterprise): không giả định SSO/audit native trả phí có trong OSS. CK audit là nguồn riêng có nhãn.
- [AgentCore enforcement modes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-enforcement-modes.html): LOG_ONLY ghi quyết định nhưng không chặn; `UpdateGateway` cần được giới hạn.

**Kế hoạch thực hiện:** `../plans/2026-12-22-secure-live-data.md`.
