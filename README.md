# Server Account Audit (ISO 27001 帳號相依性盤點 & Gemini AI 風險分析工具)

專為 **ISO 27001 密碼定期更換** 與 **停用內建 Administrator / 更換管理者帳號** 設計的輕量級、免安裝、**純唯讀 (Read-Only)** 盤點工具。

透過 Private GitHub Repo (`mydymailbox/server-account-audit`) 集中管理，在目標主機直接複製貼上指令即可執行，不需反覆傳檔，自動盤點：
- **帳號與密碼合規基準**：`Administrators` 群組人數（啟用/備援數）、密碼上次更換時間與使用天數、密碼永不過期、本機密碼原則與帳戶鎖定原則。
- **改密碼必查相依**：Windows 服務、IIS（集區/實體路徑/匿名驗證/共用組態）、工作排程、COM+、自動登入、認證管理員、MSSQL 服務與內部設定、設定檔硬編碼（自動脫敏）。
- **停用帳號隱藏地雷**：近 30 天 Event ID `4624` 外部來源 IP 追蹤、MSSQL `sysadmin` / Job Owner / DB Owner、個人目錄/憑證/ODBC。
- **Gemini AI 深度報告**：產出繁體中文互動式 HTML 報告（可直接列印 PDF 作為 ISO 27001 變更佐證）+ 脫敏 JSON。

---

## 1. 首次推送到 GitHub（在管理機執行一次）

> **⚠️ ISO 27001 資安鐵則**
> 本專案已設好 `.gitignore`，**絕對不要**把 Gemini API Key、GitHub Token 或掃描產生的 `.html` / `.json` 報告推上 GitHub。

```powershell
cd "f:\下載\腳本\account-dep-audit"
git init
git add .
git commit -m "feat: 初始化 Windows/Linux 帳號相依性盤點與 Gemini AI 工具"
git branch -M main
git remote add origin https://github.com/mydymailbox/server-account-audit.git
git push -u origin main
```

---

## 2. 建立最小權限的 GitHub 唯讀 Token（建議做法）

因本專案為 **Private Repo**，從伺服器拉取腳本需要 Token。建議建立 **Fine-grained Personal Access Token**（最安全，符合最小權限原則）：

1. 到 GitHub：**Settings → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**
2. **Repository access**：選擇 `Only select repositories` → 僅勾選 **`server-account-audit`**
3. **Permissions → Repository permissions → Contents**：設為 **`Read-only`**（其他全部保持 No access）
4. 設定合適到期日（例如 30 天或 90 天）後產生 Token（`github_pat_...`）。

---

## 3. 在 Windows Server 上執行（複製貼上即可）

請在目標 Windows Server **以系統管理員身分開啟 PowerShell**，整段複製貼上：

### 標準模式（盤點 + Gemini AI 產出中文 HTML 報告與 SOP）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ghToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host "請貼上 GitHub 唯讀 Token" -AsSecureString)))
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
$wc.Headers.Add("Authorization", "Bearer $ghToken")
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1')))
```

> 執行過程會依序用**隱藏輸入**（不留指令歷史紀錄）提示你貼上：
> 1. GitHub 唯讀 Token
> 2. Gemini API Key（若直接按 Enter 則跳過 AI，產出純本機盤點報告）

### 進階參數範例（指定帳號 / 回溯 60 天 / 自訂掃描目錄）

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ghToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR((Read-Host "請貼上 GitHub 唯讀 Token" -AsSecureString)))
$wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
$wc.Headers.Add("Authorization", "Bearer $ghToken")
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -TargetAccount "Administrator" -Days 60 -ScanPaths @("D:\Apps", "C:\Scripts")
```

### 純離線模式（不呼叫 Gemini API，只產出本機報告）

把最後一行加上 `-Offline` 即可：

```powershell
& ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -Offline
```

---

## 4. 輸出檔案位置

- 預設輸出於當前目錄；若以系統管理員開啟 PowerShell 預設停留在 `C:\Windows\System32`，腳本會自動改存至**桌面**方便檢視：
  - `AuditReport_<主機名>_<帳號>_<時間>.html`（瀏覽器開啟即可閱讀或印成 PDF）
  - `AuditReport_<主機名>_<帳號>_<時間>.json`（脫敏原始證據）

---

## 5. 未來擴展到 Linux VM

```bash
read -rsp "請貼上 GitHub 唯讀 Token: " GH_TOKEN; echo
curl -sSL -H "Authorization: Bearer ${GH_TOKEN}" \
  https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/linux/audit_linux_account.sh \
  | sudo bash -s -- root
unset GH_TOKEN
```
