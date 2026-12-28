# Demo Agentic Coding trên website CK

[Kịch bản Kiro IDE qua giao diện](KIRO-IDE-DEMO.md) · [Kịch bản local](DEMO.md) · [Runbook vận hành](PILOT.md)

Mở `/govern/dev-tools?tab=pilot` trên website CK của môi trường demo.

Developer dùng Claude Code và Codex trên macOS. Website CK là nơi cấp mã đăng ký laptop, kiểm tra model usage và thu hồi phiên. Trong buổi demo, hai client gửi yêu cầu qua LiteLLM với key ngắn hạn do CK cấp. Gateway demo dùng repo, prompt và upstream giả lập.

## Điều kiện chạy trên AWS

| Hạng mục | Điều kiện để bắt đầu rehearsal |
| --- | --- |
| Website, API và xác thực | CloudFront phục vụ website và chuyển tiếp API. `/api/v1/ping` trả 200. Yêu cầu không có token đến `/api/v1/govern/coding/sessions` trả 401. |
| Enrollment | Coding pilot đã bật. Subject của người trình bày có trong allowlist. Dùng một mã mới do web tạo để kiểm tra connector có thể đăng ký thiết bị. |
| Danh tính | Hai CK Admin dùng phiên đăng nhập riêng để yêu cầu và duyệt Secure binding, quyền cấp và thu hồi key. Developer đăng ký laptop và Operator có quyền thu hồi phiên. |
| Gateway | Binding riêng cho gateway demo hỗ trợ Messages và Responses, có HTTPS laptop truy cập được. Coding pilot có integration ID, alias Claude, alias Codex và budget. |
| Upstream | Hai alias dùng upstream giả lập của gateway demo riêng. |
| Quyền cấp, thu hồi | Admin thứ nhất yêu cầu hai pre-approval `coding_gateway_key` cho đúng integration. Admin thứ hai duyệt. Mỗi lần thu hồi phải kiểm tra một yêu cầu mới bằng grant cũ. |
| Guardrail protected | Demo này dùng dữ liệu giả lập. Buổi pilot ngân hàng yêu cầu quy trình qualification riêng. Codex 0.180.0 cần encrypted reasoning và route protected hiện từ chối dạng yêu cầu đó. |

Khi cập nhật AWS, kiểm tra image digest của task đang chạy, phiên bản frontend, HTTP status và các CloudFormation change set. Giữ bản ghi của phiên bản đang chạy để khôi phục. [Quy trình phát hành CK](../../../docs/architecture/github-actions-cicd.md)

### Cấu hình gateway giả lập

Tạo một deployment LiteLLM mới từ template đã review và image overlay đã ghi digest. Dùng một Terraform state riêng với các giá trị sau:

| Tham số template | Giá trị demo |
| --- | --- |
| `environment` | `coding-demo` |
| `synthetic_coding_demo` | `true` |
| `enabled_models` | `[]` |
| `litellm_desired_count` | `1` |
| `postgres_instance_count` | `1` cho buổi rehearsal |
| Guardrail và Langfuse | Để trống. Task chỉ có upstream giả lập trên loopback. |

Khi deployment hoàn tất, dùng `POST /api/v1/secure/integrations/discover` với `{"gateway_id":"<deployment-id>"}` để xem trước riêng binding demo. Đối chiếu ID trong kết quả rồi dùng cùng `gateway_id` và `"apply":true` để gửi yêu cầu. Admin thứ hai duyệt trong **Operate → Approvals**. Sau đó yêu cầu **Verify** cho binding demo và duyệt từ phiên còn lại.

Sau khi Secure binding được xác minh, cấu hình `CodingGatewayIntegrationId` bằng ID của binding đó, `CodingClaudeModels=pilot-claude`, `CodingCodexModels=pilot-codex` và `CodingKeyTtl=1h`. Thiết lập budget và quota phù hợp với buổi demo. Dùng chính grant mới cấp để thử cả `/v1/messages` và `/v1/responses` trước khi mời khách dùng. Các token và chi phí trên màn hình là số liệu từ yêu cầu giả lập.

## Chuẩn bị trước buổi demo

1. Chuẩn bị repo [demo-onboarding](demo-onboarding) trong một thư mục Git trên laptop. Kiểm tra `claude --version` và `codex --version` rồi ghi lại hai phiên bản vào biên bản.
2. Đăng nhập website bằng tài khoản Developer và mở một browser profile khác đăng nhập Operator. IAM xác nhận cả hai subject có trong allowlist.
3. Hai admin hoàn tất **Secure → Integrations** và **Operate → Approvals** cho binding demo. Sau khi AWS cấu hình xong, Operator mở **Pilot policies** và dùng **New policy** nếu chưa có policy. Gán Claude Code và Codex, điền `pilot-claude, pilot-codex` rồi publish. Nếu trình diễn MCP, bật MCP và thêm `onboarding_standard, draft_pr_preview` vào danh sách cho phép.
4. Mở hai terminal trong bản repo demo. Dùng connector từ checkout CK và một thư mục state mới trên mỗi terminal để tránh ảnh hưởng đến enrollment đã có trên laptop.

```sh
export CK_CONNECTOR=/absolute/path/to/ck-agentic-platform/platform/control_plane/scripts/coding-connector/ck-coding
export CK_SITE=https://your-ck-demo-site.example.com
export CK_CODING_STATE_DIR="$(mktemp -d /tmp/ck-aws-demo-device.XXXXXX)"
"$CK_CONNECTOR" enroll --api-url "$CK_SITE"
```

Chạy đoạn trên trong từng terminal sau khi tạo mã riêng cho terminal đó. Paste mã vào lời nhắc enrollment. Dùng profile web Developer trong bước này.

## Flow 1 · Developer từ laptop đến model usage

| Bước | Thao tác và lời dẫn | Dấu hiệu kiểm chứng |
| --- | --- | --- |
| 1 | Developer mở **Devices & Sessions**. Tạo hai code với tên `Claude Demo Laptop` và `Codex Demo Laptop`. | Mỗi code đổi được đúng một lần. |
| 2 | Enroll hai terminal theo đoạn lệnh ở trên. Sau đó chạy `"$CK_CONNECTOR" run claude` và `"$CK_CONNECTOR" run codex` trong terminal tương ứng. | Connector báo session ID, policy version và `route gateway`. |
| 3 | Trong mỗi client, nhập `Say hello from the synthetic onboarding repository.` | Hai client nhận nội dung của upstream demo. Giữ cả hai cửa sổ mở để giữ session active. |
| 4 | Trên website Operator, chọn **Refresh** và mở từng session theo ID trong terminal. | Đúng harness, phiên bản và model. **Model usage** hiện bản ghi token sau khi LiteLLM ghi batch. |

Lời dẫn ngắn cho khách hàng. “Đây là gateway dùng chung của đội. Tôi mở hai coding client trên laptop. Qua website, vận hành thấy phiên nào dùng alias nào, theo policy nào và dùng bao nhiêu token.”

## Flow 2 · Thu hồi một phiên trong lúc hai client đang mở

1. Operator chọn phiên Claude Code trên web và bấm **Revoke session**. Chờ **Revoke confirmed**.
2. Nhập một prompt mới trong cùng Claude Code session. Ghi lại lỗi bị từ chối và thời điểm thử. Gửi một prompt mới trong phiên Codex còn active để chứng minh phiên đó vẫn hoạt động.
3. Lặp lại với phiên Codex. Chọn **Refresh** và xuất JSON trong **Session evidence** của cả hai phiên.
4. Đối chiếu cùng một session ID giữa terminal và web. Ghi riêng HTTP của lần thử sau thu hồi và trạng thái coverage của export. Nếu thấy **Revoke pending**, chờ hoặc kiểm tra lại trước khi báo thành công.

Lời dẫn ngắn cho khách hàng. “Tôi có thể thu hồi key của một phiên từ web. Request mới dùng key cũ bị từ chối. Phiên khác vẫn làm việc theo policy của nó.”

## Flow 3 · Duyệt công cụ MCP khi có hai người trình bày

1. Developer gọi `onboarding_standard` từ một client và kiểm tra kết quả. Sau đó yêu cầu `draft_pr_preview` với title `Validate onboarding input` và summary `Synthetic demo: require a name and a valid email.`
2. Operator mở session trên web và duyệt yêu cầu trong **Tool approvals**. Developer gọi lại đúng title và summary một lần. Công cụ trả preview giả lập.
3. Gọi lại một lần nữa và đối chiếu trạng thái `approval_consumed` trên timeline.

## Biên bản và kết thúc

Ghi URL, commit web, digest backend, phiên bản hai client, session ID, alias, trạng thái policy, bằng chứng usage và kết quả sau thu hồi. Dừng tại bước lỗi nếu binding, approval hoặc usage chưa được xác nhận. Kết thúc bằng việc thoát client, thu hồi thiết bị demo từ web và chạy `"$CK_CONNECTOR" forget` trong mỗi terminal để xóa credential local.
