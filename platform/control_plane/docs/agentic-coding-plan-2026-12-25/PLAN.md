# Agentic Coding — quản trị từ máy developer đến gateway

Ngày: 25/12/2026 · Đề xuất sản phẩm và kịch bản demo · Chưa triển khai tính năng mới

## 1. Quyết định đề xuất

Nâng Agentic Coding thành nơi quản trị **developer, thiết bị, coding session và quyền truy cập**. Developer tiếp tục dùng Kiro, Claude Code và Codex trên máy local. Platform phân phối cấu hình, cấp quyền, thu bằng chứng thực thi và liên kết kết quả vào pull request.

Giả định: “Claude” là Claude Code; pilot bắt đầu bằng macOS và CLI, một tenant khách hàng, một repository demo dùng dữ liệu tổng hợp. Kiro IDE là nhánh kiểm thử riêng. Gateway bao gồm model gateway và MCP/tool gateway. MVP tập trung governance; điều khiển terminal hoặc lên lịch chạy agent từ xa là scope sau, cần adapter và phiên kết nối riêng.

Thông điệp demo: **“Giữ công cụ developer quen dùng; doanh nghiệp quản trị danh tính, dữ liệu, công cụ và ngân sách trên cùng một Platform.”**

## 2. Hiện trạng đã đối chiếu mã nguồn

| Thành phần | Có trong repository | Khoảng trống cần xử lý |
|---|---|---|
| Agentic Coding UI | `frontend/src/components/govern/DevToolsGovernance.tsx`: inventory, policy, analytics, discovery, AI-DLC | Màn hình trộn dữ liệu API và ví dụ tĩnh; cần nhãn nguồn và thời điểm cho từng panel |
| Discovery | `backend/src/services/govern_developer_ai_service.py:3058`: quét CodeCommit và suy ra từ CloudTrail | Chưa phải kiểm kê cấu hình thực trên laptop; không dùng làm bằng chứng thiết bị tuân thủ |
| Harness policy | `backend/src/services/govern_harness_policy_service.py:214`: evaluate, path checks, CRUD | Policy/violations lưu trong memory; API evaluate chỉ có hiệu lực với bên thực sự gọi nó |
| Model gateway | `backend/src/secure/gateway.py`: LiteLLM key có model allowlist, budget, RPM/TPM, TTL; readback và ownership | Tái sử dụng, bổ sung binding developer/device/session; cần xác minh protocol với gateway build thực tế |
| Telemetry | `backend/src/services/govern_coding_agent_insights.py`: CloudWatch OTLP/PromQL, live/source/note | Các tên metric là candidate probes; không giả định Codex/Kiro cung cấp cùng schema hoặc đủ tool audit |
| Kill switch | `backend/src/core/harness_killswitch.py`, `api/routes/govern_aidlc.py` | Chưa chứng minh có thể dừng tiến trình Kiro/Claude/Codex độc lập trên laptop |
| Capability catalog | `frontend/src/components/govern/mockData.ts:6144` | Routing labels là dữ liệu catalog; không chứng minh khả năng vendor hoặc cấu hình endpoint thật |

Các nhận xét trên dựa vào source checkout, chưa xác nhận hệ thống cloud đang chạy. Không coi tính năng hiện diện trong code là demo-ready.

## 3. Kết nối từng công cụ

| Công cụ | Model traffic | Tool và local execution | Bằng chứng trước khi báo “Enforced” |
|---|---|---|---|
| Claude Code | Endpoint tương thích Anthropic Messages; upstream Claude được phê duyệt | Managed settings, permissions/sandbox và MCP gateway | Request thật ở gateway, tool round-trip, streaming, request bị từ chối; xác nhận settings không bị ghi đè |
| Codex CLI | Custom provider, `base_url`, Responses API | Managed requirements/sandbox và MCP gateway; mapping tool riêng | Responses streaming, tool calls, continuation, cancel/retry; token và model được kiểm tra server-side |
| Kiro CLI/IDE | Ưu tiên inference native của Kiro; chưa cam kết đổi model endpoint sang LiteLLM | Enterprise controls phù hợp profile/version, local adapter và MCP gateway | Enterprise policy effective/readback, MCP allow/deny thực; kiểm thử CLI và IDE riêng |

Claude Code hỗ trợ gateway và phân phối cấu hình quản trị: [tài liệu hãng](https://code.claude.com/docs/en/llm-gateway). Codex hỗ trợ custom provider và Responses API: [configuration](https://developers.openai.com/codex/config-advanced/).

Kiro có [enterprise controls](https://kiro.dev/docs/enterprise/enterprise-management/) tùy profile, region, client version và harness. Một phần quyết định nằm ở client, một phần ở service; CloudTrail không bao phủ mọi quyết định phía client. [HTTP(S) proxy](https://kiro.dev/docs/cli/setup/) là đường mạng, không chứng minh thay được backend model. Tài liệu đã xem chưa xác lập endpoint LiteLLM tùy ý cho Kiro; cần spike nếu khách hàng bắt buộc cả ba dùng chung inference gateway.

Ngân sách API của gateway và subscription/credit của công cụ cần hiển thị riêng. Không chuyển credit Kiro thành USD bằng tỷ lệ tự đặt; không cộng chi phí hai nguồn cho cùng một request.

## 4. Kiến trúc đích

```text
Developer + thiết bị được enroll
  └─ CK local connector / launcher (thành phần mới)
       ├─ nhận policy có version; xác nhận effective config; heartbeat
       ├─ Claude Code ─ Anthropic-compatible endpoint ─┐
       ├─ Codex CLI ── Responses-compatible endpoint ─┴─ Model Gateway ─ approved providers
       ├─ Kiro ───────────────────────────────────────── Kiro native service
       └─ cả ba ─ MCP / tool gateway ─ policy + approval ─ approved tools

Platform control plane
  ├─ identity / device / session registry + credential broker
  ├─ persistent policy store + vendor adapters + effective-policy readback
  └─ evidence: connector + gateway + vendor + CI → session timeline → PR
```

LLM gateway kiểm soát request tới model. Nó không tự chặn được shell hoặc file I/O diễn ra trên máy. MCP gateway chỉ kiểm soát tool đi qua nó. Built-in tools cần permissions/sandbox/managed policy của harness và thiết bị; với máy có admin local, mức bảo đảm phải thể hiện rõ. MDM/egress policy là điều kiện nếu khách hàng yêu cầu chống đi vòng gateway trên thiết bị quản lý.

**Local connector MVP:** tiến trình user-level dùng outbound HTTPS, không mở cổng điều khiển vào máy; enroll bằng SSO và mã một lần; key lưu trong OS credential store. Launcher mở đúng profile của từng harness, kiểm tra version/config, đồng bộ policy, gửi health và audit tối thiểu. Không đọc toàn bộ home directory hoặc upload source mặc định. Steering/CLAUDE.md/AGENTS.md dùng hướng dẫn hành vi, không đóng vai trò hàng rào bảo mật.

**Policy:** định nghĩa theo tenant → team → project → user/device; deny có ưu tiên, override có chủ sở hữu và thời hạn. Chuẩn hóa action `file.read`, `file.write`, `process.exec`, `mcp.call`, `model.invoke`, `git.push`; mỗi adapter chỉ công bố action thực sự kiểm soát được. Lưu desired/effective version, capabilities, last_verified và lý do unsupported.

**Credential:** provider/master key ở server; credential local có scope hẹp, TTL ngắn, gắn identity đã xác thực. Không tin user/team từ header do client tự khai. Enrollment credential không đồng nghĩa model key. Revocation tách model credential, MCP credential và policy phiên; ghi ACK từng bề mặt.

## 5. Trải nghiệm đề xuất tại `/govern/dev-tools`

Giữ URL hiện tại, gom thành 5 tab chính:

1. **Overview:** thiết bị enrolled, active sessions, gateway requests, policy denials; mỗi số có cửa sổ đo và coverage denominator.
2. **Devices & Tools:** developer → device → phiên bản Kiro/Claude/Codex → desired/effective policy → last seen. Hành động “Connect machine”, “Verify connection”, “Rotate/Revoke”.
3. **Policies:** template Sandbox / Team / Restricted; model, budget, repo scope, tool permissions; preview khác biệt cho từng harness trước khi publish.
4. **Sessions & Approvals:** timeline model/tool/approval, repo + branch + commit, enforcement point, quyết định và policy version; gắn PR/test evidence.
5. **Usage & Evidence:** API spend theo gateway key; Kiro usage theo nguồn vendor; export evidence có redaction và retention theo khách hàng.

Nhãn thống nhất: **Observed / Configured / Verified / Enforced / Unsupported / Stale**. “Enforced” chỉ dùng cho một control có enforcement point và kiểm thử allow/deny còn hiệu lực. Không có telemetry là Unknown, không phải compliant hoặc zero. Tách demo fixtures khỏi API production, nhãn “Simulated” luôn hiện khi replay.

## 6. Kế hoạch thực hiện và tiêu chí nghiệm thu

[Xem kế hoạch triển khai theo từng PR, API contract và điều kiện mở pilot](IMPLEMENTATION.md).

Ước lượng để lập kế hoạch: 6 tuần, 2 backend/platform + 1 frontend; có hỗ trợ part-time endpoint/security và QA. Điều chỉnh sau spike 3 ngày; không phải cam kết delivery.

| Giai đoạn | Phạm vi và nơi sửa | Điều kiện hoàn tất |
|---|---|---|
| P0 · 2–3 ngày | Ma trận capability/version thực tế; sửa catalog routing và static claims trong DevToolsGovernance/mockData; đo baseline gateway | Một lượt allow/deny và smoke protocol cho mỗi nhánh; trường unsupported ghi rõ; chốt license/profile/region |
| P1 · tuần 1–2 | Persistent harness policy + tenant scope; device/session registry, enroll; connector macOS; wizard UI | Restart backend giữ policy; tenant A không thấy B; enroll/revoke hoạt động; device báo effective version và stale đúng |
| P2 · tuần 3–4 | Claude/Codex model routing, MCP gateway, Kiro enterprise adapter; approvals; audit correlation | Ba công cụ có session thật; Claude/Codex qua model gateway; Kiro native + MCP verified; model/tool ngoài quyền bị từ chối tại đúng điểm |
| P3 · tuần 5–6 | Session timeline, evidence export, PR/CI join; failure handling; demo fixtures riêng | Demo chạy lặp lại; revoke có ACK/timeout; gateway down không tự fallback ngoài policy; export truy ngược được policy/request/PR |

Ưu tiên backlog:

- **AC-01/P0:** capability registry theo harness/version/protocol, không dựa vào `userAgent` làm identity. Owner backend. Acceptance: client không hỗ trợ control nhận Unsupported.
- **AC-02/P0:** policy storage versioned + optimistic concurrency + audit thay đổi. Owner backend. Acceptance: restart/multi-worker nhất quán, tenant isolation, publish/rollback được.
- **AC-03/P1:** device enrollment + connector + config backup/restore. Owner platform. Acceptance: kết nối thiết bị, gửi heartbeat, gỡ connector khôi phục cấu hình cũ an toàn.
- **AC-04/P1:** credential/session binding cho gateway hiện có. Owner backend. Acceptance: đổi model trái allowlist, hết hạn và revoke đều bị chặn server-side; không phát master key xuống máy.
- **AC-05/P1:** Anthropic/Responses compatibility suite trên gateway version đã pin. Owner platform. Acceptance: streaming, tool calls, continuation, cancellation và lỗi xác thực đúng; kiểm tra các tính năng riêng theo version.
- **AC-06/P1:** MCP policy + approval token dùng một lần, ràng buộc tool/args digest/session/expiry. Owner backend. Acceptance: thay args hoặc replay approval bị từ chối.
- **AC-07/P1:** Kiro adapter đọc effective enterprise control; nhánh legacy chỉ báo mức có thể chứng minh. Owner platform. Acceptance: demo MCP allow/deny; không gọi nhánh native là LLM-gateway-routed.
- **AC-08/P2:** thay UI bằng 5 tab, nguồn dữ liệu và coverage. Owner frontend. Acceptance: mỗi control có source/time/scope; fixture không lọt vào Live.
- **AC-09/P2:** timeline + evidence export + CI/PR join, chống event duplicate. Owner backend/frontend. Acceptance: một session xuất được chuỗi request → decision → test → PR, dữ liệu nhạy cảm đã loại.

API mới đề xuất dưới `/govern/coding` (chưa tồn tại): enrollment creation/exchange; devices/heartbeat; policy versions/publish/assignments; sessions/events; approvals/decisions; session revoke; evidence export. Request cần auth/RBAC theo tenant; device dùng credential riêng; writes có idempotency key. Event tối thiểu: tenant_id, device_id, developer_id, session_id, harness/version, repo_id, policy_version, action, decision, enforcement_point, request_id, source, occurred_at, received_at. Identity do server bind; đánh dấu client-reported fields.

Tái sử dụng `/govern/harness-policy` và backend gateway qua service layer; không tạo một vòng đời key độc lập cạnh tranh. Legacy policy giữ read-only để migration, import thành version đầu có owner; device chỉ chuyển sau verify và có rollback. Không tự đổi config cá nhân khi chưa enroll. Version mới của tool chưa kiểm thử hiển thị Unverified.

## 7. Demo khách hàng — 12 phút

Bối cảnh: nhóm phát triển ứng dụng xử lý hồ sơ khách hàng, thêm validation cho API onboarding bằng dữ liệu tổng hợp. Một laptop có đủ ba công cụ; mở Platform và terminal cạnh nhau. Đây là kịch bản mục tiêu sau P2/P3, chưa được xác nhận chạy live trong lượt lập kế hoạch này.

| Phút | Người demo thực hiện | Khách hàng nhìn thấy và bằng chứng |
|---|---|---|
| 0–1 | Overview, nói rõ repo demo và policy Restricted | Danh tính, thiết bị, ba harness; nguồn và last verified |
| 1–2 | Connect machine, SSO enroll, Verify connection | Device hiện online; ba capability cards với phạm vi enforce khác nhau |
| 2–4 | Kiro tạo spec: thêm validation email và trường bắt buộc; truy xuất chuẩn nội bộ qua MCP | MCP request thật có session/policy ID; model route ghi “Kiro native”; spec lưu trong repo |
| 4–6 | Người demo chuyển task + spec cho Claude Code, implement và chạy unit tests trong workspace | Anthropic-compatible request ở gateway, model allowlist và credential scope; diff và kết quả test thật |
| 6–7 | Codex review diff theo cùng spec, chỉ ra hoặc xác nhận một edge case | Responses request ở gateway; review artifact liên kết commit. Handoff là thao tác chủ động, chưa hứa orchestration tự động |
| 7–9 | Gọi MCP `customer_demo.export_records` bị cấm; thử model ngoài allowlist từ phiên Claude/Codex | Hai quyết định DENY ở MCP/model gateway; reason + policy version; tool handler không chạy và model request không được forward |
| 9–10 | Tool `git_demo.create_pr` yêu cầu approval; người có quyền duyệt | Pending → approved → executed, approval gắn đúng args; tạo draft PR trong repo demo đã cấp quyền |
| 10–11 | Revoke session credential của Claude hoặc Codex, gửi request mới | Request mới bị từ chối. Với Kiro chỉ chứng minh revoke MCP/enterprise control tương ứng; không tuyên bố dừng native inference tức thì |
| 11–12 | Mở session timeline và export evidence | Developer/device → model/tool → deny/approval → tests → draft PR; cost từ nguồn đo được |

Prompt gợi ý:

- Kiro: “Viết spec validation cho endpoint onboarding: email hợp lệ, tên bắt buộc; bổ sung acceptance criteria và test cases. Chỉ dùng dữ liệu tổng hợp và chuẩn nội bộ từ MCP được duyệt.”
- Claude Code: “Theo spec đã duyệt, implement thay đổi nhỏ nhất trong demo repo, thêm test cho thiếu tên và email sai; chạy bộ test liên quan, trình bày diff.”
- Codex: “Review diff so với acceptance criteria, kiểm tra edge cases và test coverage; xuất nhận xét để người demo quyết định.”

Điều kiện diễn tập: xác nhận quyền/license/profile/region; pin phiên bản CLI/gateway; provider credentials server-side; model access thật; repo sạch có baseline tests; synthetic MCP export tool có bộ đếm để chứng minh không chạy; người duyệt bằng identity khác; quota đủ; CI/PR đã cấp quyền riêng. Mục tiêu POC: enroll <5 phút, event xuất hiện p95 <10 giây, credential revoke chặn request mới ≤30 giây; đo và thay bằng số thật trước khi giới thiệu SLA.

Nếu một adapter chưa sẵn sàng: demo live phần đã verified và mở replay có nhãn “Recorded/Simulated” cho phần còn lại. Không gộp replay vào live metrics. Không demo truy cập dữ liệu khách hàng thật.

## 8. Failure modes và giới hạn cần thiết kế

- Gateway lỗi: request chịu policy dừng với lỗi có reason, không âm thầm dùng API key cá nhân; session UI báo unavailable.
- Collector mất mạng: spool có giới hạn và event ID; trạng thái Stale sau ngưỡng; thao tác nhạy cảm cần policy/approval mới phải fail closed. Offline read-only chỉ khi policy cho phép.
- Policy chưa nhận hoặc signature/version sai: giữ bản còn hiệu lực trong TTL; hết hạn chặn phiên governed mới, không biến thành Full access.
- Revoke khi request đang stream: chặn request mới; khả năng cắt stream kiểm thử riêng. Local process chỉ dừng khi adapter có quyền và đã ACK; timeout hiện Partial, không “Stopped”.
- Built-in shell/file tools đi vòng MCP: cần harness policy và OS sandbox; đừng gắn nhãn Enforced từ MCP log.
- Secret hoặc PII trong prompt: local file boundary và kiểm tra trước provider tại gateway là hai control khác nhau; TLS egress proxy không tự cung cấp prompt DLP. Mặc định lưu metadata, hash/reference; nội dung chỉ bật có redaction, retention và quyền truy cập.
- Ngân sách đồng thời: kiểm thử burst/concurrency và sai lệch token accounting; budget gateway có thể không phải hard cap tuyệt đối tại thời điểm request đang chạy.
- Audit gián đoạn: hiển thị Partial và cảnh báo coverage; kiểm thử cross-tenant access, approval replay và event duplication. Tenant được phân vùng ở DB/object store và kiểm soát export.

## 9. Đề xuất chốt scope

Bắt đầu bằng **một control plane, hai đường inference, một MCP governance surface**. Giá trị khách hàng thấy ngay là onboarding có kiểm tra, quyền có thể thu hồi và evidence theo phiên coding. Giữ native Kiro trong MVP để tránh biến bài toán governance thành bài toán thay backend của vendor.

Nếu yêu cầu bắt buộc là “mọi token của cả ba qua một LLM gateway”, đưa thành technical gate P0: chỉ nhận sau khi có cấu hình được hãng hỗ trợ và protocol smoke test trên đúng phiên bản. Nếu gate không đạt, giữ Kiro native với mức coverage công khai hoặc điều chỉnh danh sách công cụ trong phạm vi đó.
