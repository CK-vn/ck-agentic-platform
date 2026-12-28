# Demo CK Gateway với Kiro IDE

**Thời lượng 6–8 phút.** Trình bày trên [CK Devices & Sessions](https://djanb8qw0jwun.cloudfront.net/govern/dev-tools?tab=pilot) và cửa sổ Kiro IDE. CK quản lý quyền gọi công cụ MCP và lưu quyết định theo phiên. Kiro dùng dịch vụ model native của Kiro. [MCP trong Kiro](https://kiro.dev/docs/mcp/)

## Chuẩn bị

1. Mở CK bằng tài khoản Developer và mở một browser profile khác cho Operator. Hai tài khoản thuộc allowlist của pilot.
2. Trên CK, vào **Pilot policies**. Chọn **New policy**, đặt tên `Kiro IDE Demo`, chọn **Kiro IDE**, bật MCP, thêm `onboarding_standard` vào allowlist và **Publish revision**. Thêm `draft_pr_preview` nếu muốn trình diễn duyệt công cụ.
3. Trên laptop, mở Kiro IDE và hoàn tất đăng nhập Kiro. Tại **Enroll a device** trên CK, chọn **Download CK Gateway for Kiro**. Trong Kiro, vào **Extensions → … → Install from VSIX…**, chọn gói vừa tải. Chỉ cần cài một lần.
4. Chọn **Open Kiro demo workspace** trên CK, đồng ý mở Kiro và tin cậy đúng thư mục `ck-kiro-onboarding-demo` do extension tạo. Nếu trình duyệt không mở được liên kết, dùng **CK Gateway: Open Kiro Demo Workspace** trong Command Palette của Kiro.

## Trình bày

| Thời gian | Thao tác trên màn hình | Lời dẫn và dấu hiệu kiểm chứng |
| --- | --- | --- |
| 0:00 | Trên CK Developer, đặt tên `Kiro Demo Laptop`, chọn **Create enrollment code** rồi **Copy code**. | “Developer đăng ký laptop bằng một mã dùng một lần.” Mã được che mặc định. |
| 1:00 | Trong cửa sổ demo Kiro, mở **Command Palette** từ menu **View**, chọn **CK Gateway: Connect Kiro** và dán mã. | Thông báo CK có session ID. Trên web **Refresh** hiện thiết bị với harness `kiro-ide` và phiên mới. |
| 2:00 | Mở **Kiro Settings → MCP Servers → ck_gateway**. Xác nhận `onboarding_standard` có trong danh sách. Trong Kiro chat, gửi `Call ck_gateway onboarding_standard with empty arguments and show the required fields.` Duyệt nếu Kiro hỏi quyền gọi công cụ. | Công cụ trả hai trường bắt buộc `name` và `email` của hồ sơ mẫu. |
| 3:00 | Trên CK Operator, mở đúng session ID. Xem sự kiện `mcp_tool_decision` cho `onboarding_standard`. | “Mỗi quyết định được gắn với phiên và revision policy.” **Model usage** hiển thị route native. |
| 4:30 | Trên CK Operator, chọn **Revoke session** và đợi **Session revoked**. Giữ nguyên cửa sổ Kiro rồi gửi prompt mới yêu cầu gọi lại công cụ. | Request mới tới công cụ CK bị từ chối. Nếu Kiro làm mới danh sách công cụ, cho khách xem server báo lỗi hoặc công cụ đã biến mất. |
| 6:00 | Tải JSON từ **Session evidence** nếu cần. Trên CK thu hồi thiết bị demo. Trong Kiro chọn **CK Gateway: Forget Kiro Enrollment** để chuẩn bị cho lần demo tiếp theo. | Đối chiếu session ID, policy, quyết định allowed và trạng thái revoked. |

**Test Tool** trong menu công cụ điền sẵn prompt vào Kiro chat. Bấm gửi và đối chiếu sự kiện MCP trên CK để xác nhận Kiro thực sự gọi công cụ.

### Phần mở rộng khi có Operator riêng

Cho phép `draft_pr_preview` trong policy. Gọi công cụ với title `Validate onboarding input` và summary `Synthetic demo: require name and email.` Mở **Tool approvals** trên CK Operator, duyệt, rồi thử lại cùng tham số tại Kiro. Kết quả là preview giả lập. Thử lần thứ ba và đối chiếu trạng thái approval đã dùng trong timeline.

## Điều kiện phát hành AWS

Website và backend phải chạy cùng bản hỗ trợ `kiro-ide`. **Download CK Gateway for Kiro** phải trả đúng gói VSIX. Backend phải có địa chỉ HTTPS của MCP route, policy Kiro IDE có MCP và hai tài khoản trình diễn được cấp đúng vai trò. Ghi kết quả của một lần gọi công cụ thành công và một lần bị từ chối sau thu hồi trước khi mời khách. Gateway LiteLLM dùng cho Claude Code và Codex thuộc buổi kiểm chứng inference riêng.
