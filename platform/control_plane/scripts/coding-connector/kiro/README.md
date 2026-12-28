# CK Gateway for Kiro

Connect Kiro IDE to a CK-governed MCP session for the synthetic onboarding demo. Kiro inference uses its native model service.

1. In **Kiro IDE → Extensions → … → Install from VSIX…**, select the package from CK.
2. On **CK → Devices & Sessions**, choose **Open Kiro demo workspace**. Review and trust the generated synthetic workspace.
3. Create a code on CK and choose **Copy code**.
4. In the Kiro demo window, choose **CK Gateway: Connect Kiro** from the Command Palette and paste the code.
5. Open **Kiro Settings → MCP Servers → ck_gateway**. Ask Kiro to call `onboarding_standard`, then inspect the session timeline on CK.
6. Revoke the session on CK. Ask Kiro to call the tool again in the same window, then choose **CK Gateway: End Kiro Session** to close the connection.

The connector puts a local, per-session relay credential in the generated workspace's MCP configuration. The CK MCP grant is kept in memory, and the device credential uses Kiro's extension SecretStorage.
