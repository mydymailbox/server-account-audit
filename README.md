# Server Account Audit (ISO 27001 帳號相依性盤點 & Gemini AI 風險分析工具)

專為 **ISO 27001 密碼定期更換** 與 **停用內建 Administrator / 更換管理者帳號** 設計的輕量級、免安裝、**純唯讀 (Read-Only)** 盤點工具。

在目標 Windows Server 複製貼上 3 行指令即可執行，盤點完成後會**自動以瀏覽器開啟繁體中文 HTML 風險報告**：
- **帳號與密碼合規基準**：`Administrators` 群組人數（啟用/備援數）、密碼上次更換時間與使用天數、密碼永不過期、本機密碼原則與帳戶鎖定原則。
- **改密碼必查相依**：Windows 服務、IIS（集區/實體路徑/匿名驗證/共用組態）、工作排程、COM+、自動登入、認證管理員、MSSQL 服務與內部設定、設定檔硬編碼（自動脫敏）。
- **停用帳號隱藏地雷**：近 30 天 Event ID `4624` 外部來源 IP 追蹤、MSSQL `sysadmin` / Job Owner / DB Owner、個人目錄/憑證/ODBC。
- **Gemini AI 深度報告**：產出繁體中文互動式 HTML 報告（可直接列印 PDF 作為 ISO 27001 變更佐證）+ 脫敏 JSON。

---

## 1. 在 Windows Server 上執行（複製貼上即可）

請在目標 Windows Server **以系統管理員身分開啟 PowerShell**，整段複製貼上：

### 標準模式（全程免互動，直接盤點並自動開啟 HTML 報告）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1')))
```

> **如何選用啟用 Gemini AI 補充判讀？**
> 執行前先設定環境變數 `$env:GEMINI_API_KEY = "你的Key"`，或在指令尾端加上 `-UseAI` 即可。預設不彈出輸入視窗，避免在 PowerShell ISE 按「取消」意外中斷執行。

### 進階參數範例（指定帳號 / 回溯 60 天 / 自訂掃描目錄）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -TargetAccount "Administrator" -Days 60 -ScanPaths @("D:\Apps", "C:\Scripts")
```

### 變更後健康覆核模式（改完密碼或停用帳號後執行抓漏！）

驗證密碼是否已更新、所有自動啟動服務（含 MSSQL / IIS）是否都在 Running，以及近期是否冒出新的 **Event ID `4625`** 登入失敗：

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -PostCheck -Offline
```

### 純離線模式 / 不自動開瀏覽器

- 純離線（不問 API Key）：加上 `-Offline`
- 不自動彈出瀏覽器（批次自動化用）：加上 `-NoOpen`

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -Offline
```

---

## 2. 輸出檔案位置

- 預設輸出於當前目錄；若以系統管理員開啟 PowerShell 預設停留在 `C:\Windows\System32`，腳本會自動改存至**桌面**，並自動開啟 HTML 報告：
  - `AuditReport_<主機名>_<帳號>_<時間>.html`（瀏覽器開啟即可閱讀或印成 PDF）
  - `AuditReport_<主機名>_<帳號>_<時間>.json`（脫敏原始證據）

---

## 3. 未來擴展到 Linux VM

```bash
curl -sSL https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/linux/audit_linux_account.sh | sudo bash -s -- root
```

---

## ⚠️ ISO 27001 維護提醒

本 Repo 為 Public，維護腳本時請**切勿**將任何公司內部 IP、帳密、Gemini API Key 或掃描報告（`.html` / `.json`）提交至 GitHub（`.gitignore` 已預設排除報告檔）。
