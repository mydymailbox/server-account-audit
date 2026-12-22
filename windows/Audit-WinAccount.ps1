<#
.SYNOPSIS
    Windows Server 帳號相依性盤點與 Gemini AI 風險分析工具 (ISO 27001 密碼更換 / 帳號停用防中斷)
.DESCRIPTION
    純唯讀 (Read-Only) 盤點工具，專為「更換 Administrator 密碼」及「停用並更換管理者帳號」前的衝擊分析設計。
    支援直接從 GitHub 一行指令執行，不需安裝 Python 或任何外部套件。
    可選擇性串接 Gemini API 產生繁體中文風險報告與變更 SOP，並自動於送出前遮蔽所有疑似密碼/金鑰欄位。
.PARAMETER TargetAccount
    要盤點的目標帳號名稱 (預設: Administrator)
.PARAMETER Days
    回溯 Windows 安全性登入紀錄 (Event ID 4624) 的天數，用於抓出外部主機連線 (預設: 30)
.PARAMETER GeminiApiKey
    Gemini API Key (強烈建議改用環境變數 $env:GEMINI_API_KEY 或留空由互動模式安全輸入，避免留在指令歷史紀錄)
.PARAMETER GeminiModel
    使用的 Gemini 模型名稱 (預設: gemini-2.5-flash)
.PARAMETER ScanPaths
    額外要掃描設定檔/腳本的本機資料夾路徑陣列 (預設會自動掃描排程腳本目錄與 C:\inetpub\wwwroot)
.PARAMETER UseAI
    互動式要求輸入 Gemini API Key 以啟用進階 AI 判讀 (若已設定環境變數 $env:GEMINI_API_KEY 則會自動啟用，預設不彈出視窗避免中斷)
.PARAMETER Offline
    純離線模式：即使環境變數有設定 GEMINI_API_KEY 也不呼叫 AI，僅產出本機報告
.PARAMETER OutputDir
    報告輸出目錄 (預設: 當前目錄，若無權限則改至桌面或暫存資料夾)
.PARAMETER NoOpen
    不要在盤點完成後自動以瀏覽器開啟 HTML 報告 (批次自動化執行時可用)
.PARAMETER PostCheck
    變更後健康覆核模式：於改完密碼或停用帳號後執行，專門驗證密碼更新狀態、自動啟動服務健康度，以及近期是否出現 Event ID 4625 登入失敗抓漏
.PARAMETER PostCheckHours
    搭配 -PostCheck 使用，檢查最近幾小時內的密碼更新與 4625 登入失敗事件 (預設: 24)
.EXAMPLE
    # 從 GitHub 一行直接執行 (互動式安全輸入 Gemini API Key，完成後自動開啟報告)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
    & ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1')))
.EXAMPLE
    # 改完密碼後執行變更後健康覆核 (-PostCheck)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
    & ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1'))) -PostCheck -Offline
#>

[CmdletBinding()]
param(
    [string]$TargetAccount = "Administrator",
    [int]$Days = 30,
    [string]$GeminiApiKey = "",
    [string]$GeminiModel = "gemini-2.5-flash",
    [string[]]$ScanPaths = @(),
    [switch]$UseAI,
    [switch]$Offline,
    [string]$OutputDir = "",
    [switch]$NoOpen,
    [switch]$PostCheck,
    [int]$PostCheckHours = 24
)

# 強制啟用 TLS 1.2 (避免 Windows Server 2012 R2 / 2016 連 GitHub 或 Gemini API 失敗)
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ErrorActionPreference = "Continue"

#region 輔助函式

function Write-Step {
    param([string]$Message)
    Write-Host "[*] $Message" -ForegroundColor Cyan
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Ok {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-AccountMatch {
    param(
        [string]$Candidate,
        [string]$Target
    )
    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    $c = $Candidate.Trim()
    $t = $Target.Trim()
    # 比對純帳號名、.\Account、HOST\Account、DOMAIN\Account、Account@domain
    $escaped = [regex]::Escape($t)
    return ($c -match "(?i)^($escaped|[^\\]+\\$escaped|$escaped@.+)$")
}

function Protect-SensitiveText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $sanitized = $Text
    # 遮蔽常見連線字串與設定檔中的密碼/金鑰/Token (ISO 27001 脫敏保護)
    $patterns = @(
        '(?i)(password|passwd|pwd|secret|apikey|api_key|access_key|client_secret|token|private_key)\s*([=:])\s*("[^"]*"|''[^'']*''|[^;\s,&]+)',
        '(?i)("(?:password|passwd|pwd|secret|apikey|apiKey|clientSecret|connectionString|token)"\s*:\s*)"([^"]*)"',
        '(?i)(password|pwd)\s*=\s*"([^"]*)"'
    )
    $sanitized = [regex]::Replace($sanitized, $patterns[0], '$1$2[REDACTED]')
    $sanitized = [regex]::Replace($sanitized, $patterns[1], '$1"[REDACTED]"')
    $sanitized = [regex]::Replace($sanitized, $patterns[2], '$1="[REDACTED]"')
    # 遮蔽命令列常見的 -p / /p / -Password 參數
    $sanitized = [regex]::Replace($sanitized, '(?i)(\s(?:-p|/p|-password|-pwd)\s+)(?:"[^"]*"|\S+)', '$1[REDACTED]')
    # 限制單行長度，避免超大壓縮檔撐爆 JSON
    if ($sanitized.Length -gt 240) {
        $sanitized = $sanitized.Substring(0, 240) + "...(truncated)"
    }
    return $sanitized
}

function Escape-Html {
    param([string]$Text)
    if ($null -eq $Text) { return "" }
    return [System.Net.WebUtility]::HtmlEncode($Text)
}

function Get-LogonTypeName {
    param([string]$Code)
    switch ($Code) {
        "2"  { return "2 (本機互動登入 Interactive)" }
        "3"  { return "3 (網路連線 Network - SMB/監控/備份/WinRM)" }
        "4"  { return "4 (批次工作 Batch - 工作排程器)" }
        "5"  { return "5 (Windows 服務 Service)" }
        "7"  { return "7 (解鎖畫面 Unlock)" }
        "8"  { return "8 (網路明文 NetworkCleartext - IIS 基本驗證等)" }
        "9"  { return "9 (新憑證 NewCredentials - RunAs /netonly)" }
        "10" { return "10 (遠端桌面 RemoteInteractive - RDP)" }
        "11" { return "11 (快取互動 CachedInteractive)" }
        default { return "$Code (其他)" }
    }
}

function Get-LogonFailureReason {
    param([string]$SubStatus, [string]$Status)
    $code = if (-not [string]::IsNullOrWhiteSpace($SubStatus) -and $SubStatus -ne "0x0") { $SubStatus.ToLower() } else { "$Status".ToLower() }
    switch ($code) {
        "0xc000006a" { return "0xc000006a (密碼錯誤 — 可能為服務或外部系統仍使用舊密碼)" }
        "0xc0000234" { return "0xc0000234 (帳號已被鎖定)" }
        "0xc0000072" { return "0xc0000072 (帳號已被停用)" }
        "0xc0000071" { return "0xc0000071 (密碼已過期)" }
        "0xc0000193" { return "0xc0000193 (帳號已到期)" }
        "0xc0000064" { return "0xc0000064 (使用者名稱不存在)" }
        "0xc000006f" { return "0xc000006f (不在允許登入時間內)" }
        "0xc0000070" { return "0xc0000070 (不允許從此工作站登入)" }
        "0xc000015b" { return "0xc000015b (未獲授與此登入類型的權限，例如被拒絕 RDP)" }
        default      { return "$code (驗證失敗)" }
    }
}

function Resolve-SidList {
    param([string]$RawCsv)
    if ([string]::IsNullOrWhiteSpace($RawCsv)) { return @() }
    $resolved = @()
    foreach ($token in ($RawCsv -split ',')) {
        $t = $token.Trim()
        if ([string]::IsNullOrWhiteSpace($t)) { continue }
        if ($t -like '*S-1-*') {
            $sidStr = $t.TrimStart('*')
            try {
                $sidObj = New-Object System.Security.Principal.SecurityIdentifier($sidStr)
                $ntAcc = $sidObj.Translate([System.Security.Principal.NTAccount]).Value
                $resolved += $ntAcc
            } catch {
                $resolved += $sidStr
            }
        } else {
            $resolved += $t
        }
    }
    return $resolved
}

function Test-IsBuiltInSystemAccount {
    param([string]$Account)
    if ([string]::IsNullOrWhiteSpace($Account)) { return $true }
    $a = $Account.Trim()
    # 排除所有 Windows 內建系統與虛擬帳戶 (無須手動維護密碼)
    if ($a -match '(?i)^(LocalSystem|LocalService|NetworkService|SYSTEM|NT AUTHORITY\\.+|NT SERVICE\\.+|BUILTIN\\.+|ApplicationPoolIdentity|IUSR|IWAM_.+|S-1-5-(18|19|20)|Everyone|Users|Authenticated Users|INTERACTIVE|SERVICE|LOCAL SERVICE|NETWORK SERVICE|Interactive User)$') {
        return $true
    }
    return $false
}

function Get-OtherCustomAccountDependencies {
    param(
        [string]$Target,
        [hashtable]$IisInfo
    )
    Write-Step "盤點全機「其他自訂帳號」(非系統虛擬帳戶，如 .\104) 綁定之服務、IIS、排程與 COM+..."
    $items = @()

    # 1. Windows Services (含 MSSQL)
    try {
        $svcs = Get-CimInstance Win32_Service -ErrorAction Stop
        foreach ($s in $svcs) {
            $sn = "$($s.StartName)".Trim()
            if ((Test-IsBuiltInSystemAccount $sn) -or (Test-AccountMatch -Candidate $sn -Target $Target)) { continue }
            $isSql = ($s.Name -match '(?i)^(MSSQL|SQLSERVERAGENT|SQLBrowser|SQLWriter|ReportServer|MSOLAP|MsDtsServer|SSIS)')
            $items += [ordered]@{
                Account  = $sn
                Category = if ($isSql) { "MSSQL 資料庫服務" } else { "Windows 服務" }
                ItemName = "$($s.DisplayName) ($($s.Name))"
                Status   = "$($s.StartMode) / $($s.State)"
                Note     = if ($isSql) { "日後更換 [$sn] 密碼時，請務必透過「SQL Server 組態管理員」同步更新，否則開機後 SQL 將無法啟動！" } else { "日後更換 [$sn] 密碼時，請同步於 services.msc 更新該服務登入密碼。" }
            }
        }
    } catch {}

    # 2. IIS 自訂帳號應用程式集區 / 實體路徑 / 匿名驗證
    if ($IisInfo -and $IisInfo.IisInstalled) {
        foreach ($p in @($IisInfo.AllCustomAppPools)) {
            $u = "$($p['UserName'])".Trim()
            if ((Test-IsBuiltInSystemAccount $u) -or (Test-AccountMatch -Candidate $u -Target $Target)) { continue }
            $items += [ordered]@{
                Account  = $u
                Category = "IIS 應用程式集區"
                ItemName = $p['PoolName']
                Status   = "IdentityType=$($p['IdentityType'])"
                Note     = "日後更換 [$u] 密碼時，請同步於 IIS 應用程式集區更新身分識別密碼。"
            }
        }
        $appHostPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
        if (Test-Path $appHostPath) {
            try {
                [xml]$xml = Get-Content -Path $appHostPath -Raw -Encoding UTF8 -ErrorAction Stop
                foreach ($vd in $xml.SelectNodes("//virtualDirectory[@userName]")) {
                    $u = "$($vd.userName)".Trim()
                    if ((Test-IsBuiltInSystemAccount $u) -or (Test-AccountMatch -Candidate $u -Target $Target)) { continue }
                    $siteNode = $vd.SelectSingleNode("ancestor::site")
                    $sName = if ($siteNode) { $siteNode.name } else { "IIS Site" }
                    $items += [ordered]@{
                        Account  = $u
                        Category = "IIS 站台連線身分"
                        ItemName = "$sName ($($vd.path))"
                        Status   = "實體路徑：$($vd.physicalPath)"
                        Note     = "日後更換 [$u] 密碼時，請同步更新站台 Connect As 連線身分密碼。"
                    }
                }
                foreach ($an in $xml.SelectNodes("//anonymousAuthentication[@userName]")) {
                    $u = "$($an.userName)".Trim()
                    if ((Test-IsBuiltInSystemAccount $u) -or (Test-AccountMatch -Candidate $u -Target $Target)) { continue }
                    $locNode = $an.SelectSingleNode("ancestor::location")
                    $loc = if ($locNode) { $locNode.path } else { "(Global / Root)" }
                    $items += [ordered]@{
                        Account  = $u
                        Category = "IIS 匿名驗證"
                        ItemName = $loc
                        Status   = "Enabled=$($an.enabled)"
                        Note     = "日後更換 [$u] 密碼時，請同步更新 IIS 匿名驗證密碼。"
                    }
                }
            } catch {}
        }
    }

    # 3. 工作排程器 (非 \Microsoft\*，使用其他自訂帳號)
    try {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike "\Microsoft\*" }
            foreach ($t in $tasks) {
                $u = "$($t.Principal.UserId)".Trim()
                if ((Test-IsBuiltInSystemAccount $u) -or (Test-AccountMatch -Candidate $u -Target $Target)) { continue }
                if ($t.TaskName -match '^(User_Feed_Synchronization-|Optimize Start Menu Cache Files-)') { continue }
                $lt = "$($t.Principal.LogonType)"
                $items += [ordered]@{
                    Account  = $u
                    Category = "工作排程器"
                    ItemName = "$($t.TaskPath)$($t.TaskName)"
                    Status   = "$($t.State) / LogonType=$lt"
                    Note     = if ($lt -eq "Password") { "已儲存密碼！日後更換 [$u] 密碼時，必須於工作排程器同步更新密碼。" } else { "目前 LogonType=$lt，停用或更名 [$u] 時請同步更換排程執行身分。" }
                }
            }
        }
    } catch {}

    # 4. COM+ 應用程式
    try {
        $catalog = New-Object -ComObject COMAdmin.COMAdminCatalog -ErrorAction Stop
        $apps = $catalog.GetCollection("Applications")
        $apps.Populate()
        foreach ($app in $apps) {
            $u = "$($app.Value('Identity'))".Trim()
            if ((Test-IsBuiltInSystemAccount $u) -or (Test-AccountMatch -Candidate $u -Target $Target)) { continue }
            $items += [ordered]@{
                Account  = $u
                Category = "COM+ 元件"
                ItemName = $app.Name
                Status   = "COM+ Identity"
                Note     = "日後更換 [$u] 密碼時，請於元件服務 (dcomcnfg) 同步更新密碼。"
            }
        }
    } catch {}

    $uniqueAccounts = @($items | ForEach-Object { $_['Account'] } | Select-Object -Unique)
    return [ordered]@{
        UniqueCustomAccounts = $uniqueAccounts
        Dependencies         = $items
    }
}

#endregion

#region 1. 系統、管理者盤點、密碼上次更換時間、密碼與防鎖死原則

function Get-PasswordPolicyInfo {
    Write-Step "盤點本機密碼原則、RDP 登入權限、Remote UAC 與稽核原則 (ISO 27001 / 防鎖死基準)..."
    $policy = [ordered]@{
        Source                        = ""
        MinimumPasswordLength         = $null
        PasswordComplexity            = $null
        MaximumPasswordAgeDays        = $null
        MinimumPasswordAgeDays        = $null
        PasswordHistoryCount          = $null
        LockoutThreshold              = $null
        LockoutDurationMin            = $null
        LockoutResetMin               = $null
        ClearTextPassword             = $null
        NewAdministratorName          = $null
        EnableAdminAccount            = $null
        AllowRdpPrincipals            = @()
        DenyRdpPrincipals             = @()
        AllowInteractivePrincipals    = @()
        DenyInteractivePrincipals     = @()
        DenyNetworkPrincipals         = @()
        RdpEnabled                    = $null
        RdpPort                       = $null
        RdpNlaEnabled                 = $null
        LocalAccountTokenFilterPolicy = $null
        LogonAuditSetting             = "未知 (需系統管理員權限)"
        LogonAuditSuccessEnabled      = $null
        LogonAuditFailureEnabled      = $null
        NetAccountsRaw                = ""
    }

    # 取得 net accounts 原始輸出作為雙重參考
    try {
        $netOut = (net accounts 2>$null) -join "`n"
        $policy.NetAccountsRaw = $netOut
    } catch {}

    # 讀取 RDP 狀態、連接埠與 NLA 設定
    try {
        $ts = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop
        $policy.RdpEnabled = ($ts.fDenyTSConnections -eq 0)
    } catch {}
    try {
        $rdpTcp = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -ErrorAction Stop
        $policy.RdpPort = [int]$rdpTcp.PortNumber
        $policy.RdpNlaEnabled = ($rdpTcp.UserAuthentication -eq 1)
    } catch {}

    # 讀取 WORKGROUP Remote UAC 設定 (LocalAccountTokenFilterPolicy)
    try {
        $polSys = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop
        if ($null -ne $polSys.LocalAccountTokenFilterPolicy) {
            $policy.LocalAccountTokenFilterPolicy = [int]$polSys.LocalAccountTokenFilterPolicy
        } else {
            $policy.LocalAccountTokenFilterPolicy = 0
        }
    } catch {}

    # 透過 auditpol 檢查 Logon 稽核原則 (使用標準 GUID，不受中英文語系影響)
    if (Test-IsAdmin) {
        try {
            $apOut = (auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" 2>$null) -join "`n"
            if ($apOut -match '(Success and Failure|成功和失敗|成功與失敗)') {
                $policy.LogonAuditSetting = "成功與失敗（已完整開啟）"
                $policy.LogonAuditSuccessEnabled = $true
                $policy.LogonAuditFailureEnabled = $true
            } elseif ($apOut -match '(Success|成功)') {
                $policy.LogonAuditSetting = "僅記錄成功（未記錄 4625 失敗）"
                $policy.LogonAuditSuccessEnabled = $true
                $policy.LogonAuditFailureEnabled = $false
            } elseif ($apOut -match '(Failure|失敗)') {
                $policy.LogonAuditSetting = "僅記錄失敗（未記錄 4624 成功）"
                $policy.LogonAuditSuccessEnabled = $false
                $policy.LogonAuditFailureEnabled = $true
            } elseif ($apOut -match '(No Auditing|沒有稽核|無稽核)') {
                $policy.LogonAuditSetting = "未開啟稽核（4624/4625 將無紀錄！）"
                $policy.LogonAuditSuccessEnabled = $false
                $policy.LogonAuditFailureEnabled = $false
            }
        } catch {}
    }

    # 優先透過 secedit 唯讀匯出標準英文鍵值 (含密碼原則與允許/拒絕登入權限)
    $tmpCfg = Join-Path $env:TEMP ("secpol_audit_" + [guid]::NewGuid().ToString("N") + ".inf")
    try {
        if (Test-IsAdmin) {
            $null = secedit /export /cfg $tmpCfg /areas SECURITYPOLICY USER_RIGHTS /quiet 2>$null
            if (Test-Path $tmpCfg) {
                $policy.Source = "secedit (SECURITYPOLICY + USER_RIGHTS)"
                $lines = Get-Content -Path $tmpCfg -ErrorAction Stop
                $kv = @{}
                foreach ($line in $lines) {
                    if ($line -match '^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$') {
                        $kv[$Matches[1]] = $Matches[2].Trim('"')
                    }
                }
                if ($kv.ContainsKey("MinimumPasswordLength")) { $policy.MinimumPasswordLength = [int]$kv["MinimumPasswordLength"] }
                if ($kv.ContainsKey("PasswordComplexity"))    { $policy.PasswordComplexity    = ([int]$kv["PasswordComplexity"] -eq 1) }
                if ($kv.ContainsKey("MaximumPasswordAge"))    { $policy.MaximumPasswordAgeDays= [int]$kv["MaximumPasswordAge"] }
                if ($kv.ContainsKey("MinimumPasswordAge"))    { $policy.MinimumPasswordAgeDays= [int]$kv["MinimumPasswordAge"] }
                if ($kv.ContainsKey("PasswordHistorySize"))   { $policy.PasswordHistoryCount  = [int]$kv["PasswordHistorySize"] }
                if ($kv.ContainsKey("LockoutBadCount"))       { $policy.LockoutThreshold      = [int]$kv["LockoutBadCount"] }
                if ($kv.ContainsKey("LockoutDuration"))       { $policy.LockoutDurationMin    = [int]$kv["LockoutDuration"] }
                if ($kv.ContainsKey("ResetLockoutCount"))     { $policy.LockoutResetMin       = [int]$kv["ResetLockoutCount"] }
                if ($kv.ContainsKey("ClearTextPassword"))     { $policy.ClearTextPassword     = ([int]$kv["ClearTextPassword"] -eq 1) }
                if ($kv.ContainsKey("NewAdministratorName"))  { $policy.NewAdministratorName  = $kv["NewAdministratorName"] }
                if ($kv.ContainsKey("EnableAdminAccount"))    { $policy.EnableAdminAccount    = ([int]$kv["EnableAdminAccount"] -eq 1) }

                if ($kv.ContainsKey("SeRemoteInteractiveLogonRight"))     { $policy.AllowRdpPrincipals         = (Resolve-SidList $kv["SeRemoteInteractiveLogonRight"]) }
                if ($kv.ContainsKey("SeDenyRemoteInteractiveLogonRight")) { $policy.DenyRdpPrincipals          = (Resolve-SidList $kv["SeDenyRemoteInteractiveLogonRight"]) }
                if ($kv.ContainsKey("SeInteractiveLogonRight"))           { $policy.AllowInteractivePrincipals = (Resolve-SidList $kv["SeInteractiveLogonRight"]) }
                if ($kv.ContainsKey("SeDenyInteractiveLogonRight"))       { $policy.DenyInteractivePrincipals  = (Resolve-SidList $kv["SeDenyInteractiveLogonRight"]) }
                if ($kv.ContainsKey("SeDenyNetworkLogonRight"))           { $policy.DenyNetworkPrincipals      = (Resolve-SidList $kv["SeDenyNetworkLogonRight"]) }
            }
        }
    } catch {
        Write-Warn "無法透過 secedit 讀取本機安全性原則: $($_.Exception.Message)"
    } finally {
        if (Test-Path $tmpCfg) { Remove-Item $tmpCfg -Force -ErrorAction SilentlyContinue }
    }

    # 若非系統管理員無法跑 secedit，嘗試從 net accounts 解析基本數值
    if ([string]::IsNullOrWhiteSpace($policy.Source) -and -not [string]::IsNullOrWhiteSpace($policy.NetAccountsRaw)) {
        $policy.Source = "net accounts (簡易備援)"
        foreach ($line in ($policy.NetAccountsRaw -split "\r?\n")) {
            if ($line -match '(Minimum password length|密碼最短長度|密碼長度下限).*?:\s*(\d+)') {
                $policy.MinimumPasswordLength = [int]$Matches[2]
            } elseif ($line -match '(Maximum password age|密碼最長(?:使用期限|存留期)).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.MaximumPasswordAgeDays = if ($val -match '^\d+$') { [int]$val } else { -1 }
            } elseif ($line -match '(Minimum password age|密碼最短(?:使用期限|存留期)).*?:\s*(\d+)') {
                $policy.MinimumPasswordAgeDays = [int]$Matches[2]
            } elseif ($line -match '(Length of password history|密碼(?:歷程記錄|維護的歷程記錄)).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.PasswordHistoryCount = if ($val -match '^\d+$') { [int]$val } else { 0 }
            } elseif ($line -match '(Lockout threshold|鎖定(?:閾值|臨界值)).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.LockoutThreshold = if ($val -match '^\d+$') { [int]$val } else { 0 }
            } elseif ($line -match '(Lockout duration|鎖定(?:期間|持續期間)).*?:\s*(\d+)') {
                $policy.LockoutDurationMin = [int]$Matches[2]
            } elseif ($line -match '(Lockout observation window|鎖定(?:觀察|觀測)).*?:\s*(\d+)') {
                $policy.LockoutResetMin = [int]$Matches[2]
            }
        }
    }

    return $policy
}

function Get-LocalUserPasswordDetails {
    # 收集每個本機帳號的密碼更換時間、已用天數、永不過期、上次登入、鎖定狀態、強制下次改密與帳號到期
    $map = @{}
    $now = Get-Date

    # 先透過 ADSI 取得所有帳號的精準 Flags (LockedOut / MustChangePwdAtNextLogon / PasswordNotRequired)
    $adsiFlags = @{}
    try {
        $comp = [ADSI]"WinNT://$env:COMPUTERNAME"
        foreach ($child in $comp.Children) {
            if ($child.SchemaClassName -eq "User") {
                $uname = "$($child.Name)".ToLower()
                $flags = [int]$child.UserFlags.Value
                $isLocked = $false
                try { $isLocked = [bool]$child.InvokeGet("IsAccountLocked") } catch { $isLocked = (($flags -band 0x0010) -ne 0) }
                $pwdExpiredFlag = $false
                try { $pwdExpiredFlag = ([int]$child.PasswordExpired.Value -eq 1) } catch {}
                $ageSec = $null
                try { $ageSec = [double]$child.PasswordAge.Value } catch {}
                $lastLogin = $null
                try { if ($child.LastLogin.Value) { $lastLogin = [datetime]$child.LastLogin.Value } } catch {}
                $acctExp = $null
                try {
                    if ($child.AccountExpirationDate.Value) {
                        $dtExp = [datetime]$child.AccountExpirationDate.Value
                        if ($dtExp.Year -gt 1970 -and $dtExp.Year -lt 2100) { $acctExp = $dtExp }
                    }
                } catch {}
                $adsiFlags[$uname] = [ordered]@{
                    Disabled                 = (($flags -band 0x0002) -ne 0)
                    PasswordNeverExpires     = (($flags -band 0x10000) -ne 0)
                    PasswordNotRequired      = (($flags -band 0x0020) -ne 0)
                    LockedOut                = $isLocked
                    MustChangePwdAtNextLogon = $pwdExpiredFlag
                    PasswordAgeSec           = $ageSec
                    LastLogin                = $lastLogin
                    AccountExpires           = $acctExp
                }
            }
        }
    } catch {}

    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        try {
            $users = Get-LocalUser -ErrorAction Stop
            foreach ($u in $users) {
                $key = $u.Name.ToLower()
                $af = $adsiFlags[$key]
                $pwdLastSet = $u.PasswordLastSet
                $ageDays = if ($null -ne $pwdLastSet) { [math]::Round(($now - $pwdLastSet).TotalDays, 1) } else { $null }
                $lastLogonDays = if ($null -ne $u.LastLogon) { [math]::Round(($now - $u.LastLogon).TotalDays, 1) } else { $null }
                $acctExpObj = if ($null -ne $u.AccountExpires) { $u.AccountExpires } elseif ($af) { $af.AccountExpires } else { $null }
                $isAcctExpired = ($null -ne $acctExpObj -and $acctExpObj -lt $now)
                $map[$key] = [ordered]@{
                    Enabled                  = [bool]$u.Enabled
                    PasswordLastSet          = if ($null -ne $pwdLastSet) { $pwdLastSet.ToString("yyyy-MM-dd HH:mm:ss") } else { "從未設定或無法讀取" }
                    PasswordAgeDays          = $ageDays
                    PasswordExpires          = if ($null -ne $u.PasswordExpires) { $u.PasswordExpires.ToString("yyyy-MM-dd HH:mm:ss") } else { "永不過期 / 未到期" }
                    PasswordNeverExpires     = ($null -eq $u.PasswordExpires)
                    PasswordNotRequired      = if ($af) { $af.PasswordNotRequired } else { $false }
                    LockedOut                = if ($af) { $af.LockedOut } else { $false }
                    MustChangePwdAtNextLogon = if ($af) { $af.MustChangePwdAtNextLogon } else { $false }
                    AccountExpires           = if ($null -ne $acctExpObj) { $acctExpObj.ToString("yyyy-MM-dd HH:mm:ss") } else { "永不到期" }
                    IsAccountExpired         = $isAcctExpired
                    LastLogon                = if ($null -ne $u.LastLogon) { $u.LastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { "無紀錄" }
                    LastLogonDaysAgo         = $lastLogonDays
                }
            }
            return $map
        } catch {}
    }

    # 相容舊版 Windows Server 2012 R2 (純 ADSI)
    foreach ($key in $adsiFlags.Keys) {
        $af = $adsiFlags[$key]
        $pwdLastSetStr = "從未設定或無法讀取"
        $ageDays = $null
        if ($null -ne $af.PasswordAgeSec -and $af.PasswordAgeSec -gt 0) {
            $dt = $now.AddSeconds(-$af.PasswordAgeSec)
            $pwdLastSetStr = $dt.ToString("yyyy-MM-dd HH:mm:ss")
            $ageDays = [math]::Round($af.PasswordAgeSec / 86400, 1)
        }
        $lastLogonStr = if ($null -ne $af.LastLogin) { $af.LastLogin.ToString("yyyy-MM-dd HH:mm:ss") } else { "無紀錄" }
        $lastLogonDays = if ($null -ne $af.LastLogin) { [math]::Round(($now - $af.LastLogin).TotalDays, 1) } else { $null }
        $isAcctExpired = ($null -ne $af.AccountExpires -and $af.AccountExpires -lt $now)
        $map[$key] = [ordered]@{
            Enabled                  = (-not $af.Disabled)
            PasswordLastSet          = $pwdLastSetStr
            PasswordAgeDays          = $ageDays
            PasswordExpires          = if ($af.PasswordNeverExpires) { "永不過期" } else { "依原則計算" }
            PasswordNeverExpires     = $af.PasswordNeverExpires
            PasswordNotRequired      = $af.PasswordNotRequired
            LockedOut                = $af.LockedOut
            MustChangePwdAtNextLogon = $af.MustChangePwdAtNextLogon
            AccountExpires           = if ($null -ne $af.AccountExpires) { $af.AccountExpires.ToString("yyyy-MM-dd HH:mm:ss") } else { "永不到期" }
            IsAccountExpired         = $isAcctExpired
            LastLogon                = $lastLogonStr
            LastLogonDaysAgo         = $lastLogonDays
        }
    }

    return $map
}

function Get-SystemAndAccountInfo {
    param([string]$Target)
    Write-Step "盤點系統資訊、本機管理者健康度、密碼上次更換時間與帳號衛生..."
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $pwdDetailMap = Get-LocalUserPasswordDetails
    $pwdPolicy = Get-PasswordPolicyInfo

    $localUsers = @()
    $localUserByName = @{}
    $targetUserObj = $null
    $builtInAdminObj = $null
    $guestUserObj = $null
    $emptyPwdAllowed = @()

    try {
        $wmiUsers = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop
        foreach ($u in $wmiUsers) {
            $isBuiltInAdmin = ($u.SID -like "S-1-5-21-*-500")
            $isGuest = ($u.SID -like "S-1-5-21-*-501")
            $pd = $pwdDetailMap[$u.Name.ToLower()]
            $enabledVal = if ($pd) { $pd.Enabled } else { (-not $u.Disabled) }
            $lockedVal = if ($pd) { ($pd.LockedOut -or [bool]$u.Lockout) } else { [bool]$u.Lockout }
            $pwdNotReqVal = if ($pd) { ($pd.PasswordNotRequired -or (-not [bool]$u.PasswordRequired)) } else { (-not [bool]$u.PasswordRequired) }

            $item = [ordered]@{
                Name                     = $u.Name
                FullName                 = $u.FullName
                SID                      = $u.SID
                IsBuiltInAdmin           = $isBuiltInAdmin
                IsGuest                  = $isGuest
                Enabled                  = $enabledVal
                Disabled                 = [bool]$u.Disabled
                LockedOut                = $lockedVal
                MustChangePwdAtNextLogon = if ($pd) { $pd.MustChangePwdAtNextLogon } else { $false }
                PasswordNotRequired      = $pwdNotReqVal
                AccountExpires           = if ($pd) { $pd.AccountExpires } else { "永不到期" }
                IsAccountExpired         = if ($pd) { $pd.IsAccountExpired } else { $false }
                PasswordLastSet          = if ($pd) { $pd.PasswordLastSet } else { "無法讀取" }
                PasswordAgeDays          = if ($pd) { $pd.PasswordAgeDays } else { $null }
                PasswordNeverExpires     = if ($pd) { $pd.PasswordNeverExpires } else { (-not $u.PasswordExpires) }
                PasswordExpires          = if ($pd) { $pd.PasswordExpires } else { "" }
                LastLogon                = if ($pd) { $pd.LastLogon } else { "無法讀取" }
                LastLogonDaysAgo         = if ($pd) { $pd.LastLogonDaysAgo } else { $null }
                Status                   = $u.Status
            }
            $localUsers += $item
            $localUserByName[$u.Name.ToLower()] = $item
            if ($isBuiltInAdmin) { $builtInAdminObj = $item }
            if ($isGuest) { $guestUserObj = $item }
            if ($u.Name -ieq $Target) { $targetUserObj = $item }
            if ($enabledVal -and $pwdNotReqVal) { $emptyPwdAllowed += $u.Name }
        }
    } catch {
        Write-Warn "無法透過 WMI 讀取本機帳號清單: $($_.Exception.Message)"
    }

    $adminMembers = @()
    try {
        if (Get-Command Get-LocalGroupMember -ErrorAction SilentlyContinue) {
            $members = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
            foreach ($m in $members) {
                $shortName = ($m.Name -split '\\')[-1]
                $lu = if ($m.PrincipalSource -eq "Local" -and $localUserByName.ContainsKey($shortName.ToLower())) { $localUserByName[$shortName.ToLower()] } else { $null }
                $isHealthy = if ($lu) {
                    ($lu.Enabled -and (-not $lu.LockedOut) -and (-not $lu.IsAccountExpired) -and (-not $lu.MustChangePwdAtNextLogon))
                } else { $true }
                $adminMembers += [ordered]@{
                    Name                     = $m.Name
                    ShortName                = $shortName
                    ObjectClass              = "$($m.ObjectClass)"
                    PrincipalSource          = "$($m.PrincipalSource)"
                    IsTarget                 = (Test-AccountMatch -Candidate $m.Name -Target $Target)
                    IsBuiltInAdmin           = if ($lu) { $lu.IsBuiltInAdmin } else { $false }
                    Enabled                  = if ($lu) { $lu.Enabled } else { $true }
                    LockedOut                = if ($lu) { $lu.LockedOut } else { $false }
                    MustChangePwdAtNextLogon = if ($lu) { $lu.MustChangePwdAtNextLogon } else { $false }
                    IsAccountExpired         = if ($lu) { $lu.IsAccountExpired } else { $false }
                    IsHealthyForLogin        = $isHealthy
                    PasswordLastSet          = if ($lu) { $lu.PasswordLastSet } else { "(網域/群組帳號請查 AD)" }
                    PasswordAgeDays          = if ($lu) { $lu.PasswordAgeDays } else { $null }
                    PasswordNeverExpires     = if ($lu) { $lu.PasswordNeverExpires } else { $null }
                    LastLogon                = if ($lu) { $lu.LastLogon } else { "(網域/群組)" }
                    LastLogonDaysAgo         = if ($lu) { $lu.LastLogonDaysAgo } else { $null }
                }
            }
        } else {
            $group = [ADSI]"WinNT://$env:COMPUTERNAME/Administrators,group"
            foreach ($m in @($group.Invoke("Members"))) {
                $path = $m.GetType().InvokeMember("ADsPath", 'GetProperty', $null, $m, $null)
                $name = ($path -replace '^WinNT://', '').Replace('/', '\')
                $shortName = ($name -split '\\')[-1]
                $lu = if ($localUserByName.ContainsKey($shortName.ToLower())) { $localUserByName[$shortName.ToLower()] } else { $null }
                $isHealthy = if ($lu) {
                    ($lu.Enabled -and (-not $lu.LockedOut) -and (-not $lu.IsAccountExpired) -and (-not $lu.MustChangePwdAtNextLogon))
                } else { $true }
                $adminMembers += [ordered]@{
                    Name                     = $name
                    ShortName                = $shortName
                    ObjectClass              = "Unknown"
                    PrincipalSource          = if ($lu) { "Local" } else { "Domain/ADSI" }
                    IsTarget                 = (Test-AccountMatch -Candidate $name -Target $Target)
                    IsBuiltInAdmin           = if ($lu) { $lu.IsBuiltInAdmin } else { $false }
                    Enabled                  = if ($lu) { $lu.Enabled } else { $true }
                    LockedOut                = if ($lu) { $lu.LockedOut } else { $false }
                    MustChangePwdAtNextLogon = if ($lu) { $lu.MustChangePwdAtNextLogon } else { $false }
                    IsAccountExpired         = if ($lu) { $lu.IsAccountExpired } else { $false }
                    IsHealthyForLogin        = $isHealthy
                    PasswordLastSet          = if ($lu) { $lu.PasswordLastSet } else { "(網域/群組帳號請查 AD)" }
                    PasswordAgeDays          = if ($lu) { $lu.PasswordAgeDays } else { $null }
                    PasswordNeverExpires     = if ($lu) { $lu.PasswordNeverExpires } else { $null }
                    LastLogon                = if ($lu) { $lu.LastLogon } else { "(網域/群組)" }
                    LastLogonDaysAgo         = if ($lu) { $lu.LastLogonDaysAgo } else { $null }
                }
            }
        }
    } catch {
        Write-Warn "無法讀取 Administrators 群組成員: $($_.Exception.Message)"
    }

    $totalAdmins = @($adminMembers).Count
    $enabledAdmins = @($adminMembers | Where-Object { $_.Enabled -eq $true }).Count
    $otherEnabledAdmins = @($adminMembers | Where-Object { (-not $_.IsTarget) -and ($_.Enabled -eq $true) }).Count
    $healthyBackupAdmins = @($adminMembers | Where-Object { (-not $_.IsTarget) -and ($_.IsHealthyForLogin -eq $true) }).Count

    return [ordered]@{
        Hostname                  = $env:COMPUTERNAME
        Domain                    = if ($cs) { $cs.Domain } else { $env:USERDOMAIN }
        PartOfDomain              = if ($cs) { [bool]$cs.PartOfDomain } else { $false }
        OSCaption                 = if ($os) { $os.Caption } else { "Unknown" }
        OSVersion                 = if ($os) { $os.Version } else { "Unknown" }
        LastBootUpTime            = if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
        ScanTime                  = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        ExecutedBy                = "$env:USERDOMAIN\$env:USERNAME"
        IsElevatedAdmin           = (Test-IsAdmin)
        TargetAccount             = $Target
        TargetAccountDetail       = $targetUserObj
        BuiltInAdminDetail        = $builtInAdminObj
        GuestAccountEnabled       = if ($guestUserObj) { [bool]$guestUserObj.Enabled } else { $false }
        EmptyPasswordAllowedUsers = $emptyPwdAllowed
        LocalUsersTotalCount      = @($localUsers).Count
        LocalUsersEnabledCount    = @($localUsers | Where-Object { $_.Enabled -eq $true }).Count
        AdminTotalCount           = $totalAdmins
        AdminEnabledCount         = $enabledAdmins
        OtherEnabledAdminCount    = $otherEnabledAdmins
        HealthyBackupAdminCount   = $healthyBackupAdmins
        OtherAdminCount           = @($adminMembers | Where-Object { -not $_.IsTarget }).Count
        AdministratorsGroup       = $adminMembers
        PasswordPolicy            = $pwdPolicy
    }
}

#endregion

#region 2. Windows 服務盤點 (含 SQL Server 標記)

function Get-ServiceDependencies {
    param([string]$Target)
    Write-Step "盤點全機 Windows Services (含 MSSQL / 第三方業務 / 備份服務啟動帳號與程式目錄)..."
    $matched = @()
    $sqlServices = @()
    $keyAppServices = @()
    $thirdPartyDirs = @()
    $totalScanned = 0
    $winDir = $env:windir.TrimEnd('\')

    try {
        $services = Get-CimInstance Win32_Service -ErrorAction Stop
        foreach ($svc in $services) {
            $totalScanned++
            $isSql = ($svc.Name -match '(?i)^(MSSQL|SQLSERVERAGENT|SQLBrowser|SQLWriter|ReportServer|MSOLAP|MsDtsServer|SSIS)')
            $usesTarget = (Test-AccountMatch -Candidate $svc.StartName -Target $Target)

            # 解析執行檔目錄，找出非 Windows 內建的第三方業務/ERP/備份服務
            $exeDir = ""
            if (-not [string]::IsNullOrWhiteSpace($svc.PathName)) {
                $rawPath = $svc.PathName.Trim()
                if ($rawPath -match '^"([^"]+\.exe)"') {
                    $exePath = $Matches[1]
                } elseif ($rawPath -match '^([^\s]+\.exe)') {
                    $exePath = $Matches[1]
                } else {
                    $exePath = ""
                }
                if (-not [string]::IsNullOrWhiteSpace($exePath) -and (Test-Path $exePath -ErrorAction SilentlyContinue)) {
                    $exeDir = Split-Path -Path $exePath -Parent
                }
            }

            $isThirdParty = (-not [string]::IsNullOrWhiteSpace($exeDir)) -and ($exeDir -notlike "$winDir*") -and ($exeDir -notlike "*\Microsoft\Edge*") -and ($exeDir -notlike "*\Windows Defender*")
            if ($isThirdParty -and ($thirdPartyDirs -notcontains $exeDir) -and ($thirdPartyDirs.Count -lt 12)) {
                $thirdPartyDirs += $exeDir
            }

            if ($isSql) {
                $sqlServices += [ordered]@{
                    Name        = $svc.Name
                    DisplayName = $svc.DisplayName
                    StartName   = $svc.StartName
                    StartMode   = $svc.StartMode
                    State       = $svc.State
                    UsesTarget  = $usesTarget
                }
            }

            if ($isSql -or $isThirdParty -or ($svc.Name -match '(?i)^(W3SVC|FTPSVC|WMSVC|Apache|Tomcat|Nginx|MySQL|MariaDB|postgresql|MongoDB|Veeam|Zabbix|PRTG|Acronis|wbengine|FileZilla)')) {
                if ($keyAppServices.Count -lt 45) {
                    $keyAppServices += [ordered]@{
                        Name        = $svc.Name
                        DisplayName = $svc.DisplayName
                        StartName   = if ([string]::IsNullOrWhiteSpace($svc.StartName)) { "LocalSystem" } else { $svc.StartName }
                        StartMode   = $svc.StartMode
                        State       = $svc.State
                        Category    = if ($isSql) { "MSSQL" } elseif ($svc.Name -match '(?i)^(W3SVC|FTPSVC|WMSVC)') { "IIS/Web" } else { "第三方/業務服務" }
                        UsesTarget  = $usesTarget
                    }
                }
            }

            if ($usesTarget) {
                $matched += [ordered]@{
                    Name        = $svc.Name
                    DisplayName = $svc.DisplayName
                    StartName   = $svc.StartName
                    StartMode   = $svc.StartMode
                    State       = $svc.State
                    IsSqlServer = $isSql
                    PathName    = (Protect-SensitiveText $svc.PathName)
                }
            }
        }
    } catch {
        Write-Warn "盤點服務失敗: $($_.Exception.Message)"
    }
    return [ordered]@{
        TotalServicesScanned = $totalScanned
        MatchedServices      = $matched
        AllSqlServices       = $sqlServices
        KeyAppServices       = $keyAppServices
        ThirdPartyServiceDirs= $thirdPartyDirs
    }
}

#endregion

#region 3. IIS 網站、應用程式集區與共用組態盤點 (直接解析 XML，免載入模組)

function Get-IisDependencies {
    param([string]$Target)
    Write-Step "盤點 IIS 應用程式集區、網站實體路徑認證、匿名驗證與共用組態..."
    $appHostPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
    $redirectPath = "$env:windir\System32\inetsrv\config\redirection.config"

    $result = [ordered]@{
        IisInstalled           = (Test-Path $appHostPath)
        TotalAppPoolsScanned   = 0
        TotalSitesScanned      = 0
        DefaultPoolIdentity    = "ApplicationPoolIdentity"
        SitesOverview          = @()
        AppPoolsUsingTarget    = @()
        AllCustomAppPools      = @()
        VirtualDirsUsingTarget = @()
        AnonAuthUsingTarget    = @()
        SharedConfigUsingTarget= @()
        SitePhysicalPaths      = @()
    }

    if (-not $result.IisInstalled) {
        return $result
    }

    try {
        [xml]$xml = Get-Content -Path $appHostPath -Raw -Encoding UTF8 -ErrorAction Stop

        # 檢查全域 applicationPoolDefaults
        $defPm = $xml.SelectSingleNode("//system.applicationHost/applicationPools/applicationPoolDefaults/processModel")
        if ($defPm) {
            $defType = if ($defPm.identityType) { $defPm.identityType } else { "ApplicationPoolIdentity" }
            $defUser = if ($defPm.userName) { $defPm.userName } else { "" }
            $result.DefaultPoolIdentity = if (-not [string]::IsNullOrWhiteSpace($defUser)) { "$defType ($defUser)" } else { $defType }
            if (Test-AccountMatch -Candidate $defUser -Target $Target) {
                $result.AppPoolsUsingTarget += [ordered]@{
                    PoolName     = "(全域預設 applicationPoolDefaults)"
                    AutoStart    = "true"
                    IdentityType = $defType
                    UserName     = $defUser
                    UsesTarget   = $true
                }
            }
        }

        # 應用程式集區 (同步建立對照表供 SitesOverview 使用)
        $poolIdentityMap = @{}
        $pools = $xml.SelectNodes("//system.applicationHost/applicationPools/add")
        foreach ($p in $pools) {
            $result.TotalAppPoolsScanned++
            $pm = $p.SelectSingleNode("processModel")
            $idType = if ($pm -and $pm.identityType) { $pm.identityType } else { "ApplicationPoolIdentity" }
            $user = if ($pm -and $pm.userName) { $pm.userName } else { "" }
            $poolIdentityMap[$p.name] = if (-not [string]::IsNullOrWhiteSpace($user)) { "$idType ($user)" } else { $idType }
            if ($idType -eq "SpecificUser" -or -not [string]::IsNullOrWhiteSpace($user)) {
                $entry = [ordered]@{
                    PoolName     = $p.name
                    AutoStart    = $p.autoStart
                    IdentityType = $idType
                    UserName     = $user
                    UsesTarget   = (Test-AccountMatch -Candidate $user -Target $Target)
                }
                $result.AllCustomAppPools += $entry
                if ($entry.UsesTarget) {
                    $result.AppPoolsUsingTarget += $entry
                }
            }
        }

        # 網站與虛擬目錄 (Connect As / 實體路徑認證 + 站台清單總覽)
        $sites = $xml.SelectNodes("//system.applicationHost/sites/site")
        foreach ($s in $sites) {
            $result.TotalSitesScanned++
            $siteName = $s.name
            $bindings = @($s.SelectNodes("bindings/binding") | ForEach-Object { "$($_.protocol):$($_.bindingInformation)" }) -join ", "
            $rootApp = $s.SelectSingleNode("application[@path='/']")
            $appPoolName = if ($rootApp -and $rootApp.applicationPool) { $rootApp.applicationPool } else { "DefaultAppPool" }
            $poolIdDesc = if ($poolIdentityMap.ContainsKey($appPoolName)) { $poolIdentityMap[$appPoolName] } else { "ApplicationPoolIdentity" }
            $rootVd = if ($rootApp) { $rootApp.SelectSingleNode("virtualDirectory[@path='/']") } else { $null }
            $rootPhys = if ($rootVd) { [Environment]::ExpandEnvironmentVariables($rootVd.physicalPath) } else { "" }

            $result.SitesOverview += [ordered]@{
                SiteName     = $siteName
                Bindings     = $bindings
                AppPool      = $appPoolName
                PoolIdentity = $poolIdDesc
                PhysicalPath = $rootPhys
            }

            $vdirs = $s.SelectNodes(".//virtualDirectory")
            foreach ($vd in $vdirs) {
                $physPath = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
                if (-not [string]::IsNullOrWhiteSpace($physPath) -and ($result.SitePhysicalPaths -notcontains $physPath)) {
                    $result.SitePhysicalPaths += $physPath
                }
                $vdUser = $vd.userName
                if (Test-AccountMatch -Candidate $vdUser -Target $Target) {
                    $result.VirtualDirsUsingTarget += [ordered]@{
                        SiteName     = $siteName
                        VirtualPath  = $vd.path
                        PhysicalPath = $physPath
                        UserName     = $vdUser
                    }
                }
            }
        }

        # 匿名驗證 (Anonymous Authentication) 綁定特定帳號
        $anonNodes = $xml.SelectNodes("//anonymousAuthentication[@userName]")
        foreach ($an in $anonNodes) {
            $anUser = $an.userName
            if (Test-AccountMatch -Candidate $anUser -Target $Target) {
                $parentLoc = $an.SelectSingleNode("ancestor::location")
                $locPath = if ($parentLoc) { $parentLoc.path } else { "(Global / Root)" }
                $result.AnonAuthUsingTarget += [ordered]@{
                    LocationPath = $locPath
                    Enabled      = $an.enabled
                    UserName     = $anUser
                }
            }
        }
    } catch {
        Write-Warn "解析 IIS applicationHost.config 失敗: $($_.Exception.Message)"
    }

    # IIS 共用組態 (redirection.config)
    if (Test-Path $redirectPath) {
        try {
            [xml]$rxml = Get-Content -Path $redirectPath -Raw -Encoding UTF8 -ErrorAction Stop
            $cfgRedir = $rxml.SelectSingleNode("//configurationRedirection")
            if ($cfgRedir -and $cfgRedir.enabled -ieq "true") {
                if (Test-AccountMatch -Candidate $cfgRedir.userName -Target $Target) {
                    $result.SharedConfigUsingTarget += [ordered]@{
                        Enabled  = $cfgRedir.enabled
                        Path     = $cfgRedir.path
                        UserName = $cfgRedir.userName
                    }
                }
            }
        } catch {
            Write-Warn "解析 IIS redirection.config 失敗: $($_.Exception.Message)"
        }
    }

    return $result
}

#endregion

#region 4. 工作排程器 (Task Scheduler) 盤點

function Get-ScheduledTaskDependencies {
    param([string]$Target)
    Write-Step "盤點全機工作排程器 (Task Scheduler，含執行身分與命令參數檢查)..."
    $matchedTasks = @()
    $referencedScripts = @()
    $totalTasksScanned = 0

    try {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike "\Microsoft\*" }
            foreach ($t in $tasks) {
                $totalTasksScanned++
                $userId = $t.Principal.UserId
                $logonType = "$($t.Principal.LogonType)"
                $actionsText = @()
                foreach ($a in $t.Actions) {
                    $exec = "$($a.Execute) $($a.Arguments)".Trim()
                    if (-not [string]::IsNullOrWhiteSpace($exec)) {
                        $actionsText += (Protect-SensitiveText $exec)
                        $matches = [regex]::Matches($exec, '(?i)[A-Z]:\\[^"''\s]+\.(ps1|bat|cmd|vbs|py|config|ini)')
                        foreach ($m in $matches) {
                            if ((Test-Path $m.Value) -and ($referencedScripts -notcontains $m.Value)) {
                                $referencedScripts += $m.Value
                            }
                        }
                    }
                }
                $joinedAction = ($actionsText -join " | ")
                $userMatch = (Test-AccountMatch -Candidate $userId -Target $Target)
                $pathMatch = ($joinedAction -match "(?i)C:\\Users\\$([regex]::Escape($Target))\\")
                $cmdRefMatch = ($joinedAction -match "(?i)\b(net\s+use|runas)\b.*\b$([regex]::Escape($Target))\b")
                $isSystemNoise = ($t.TaskName -match '^(User_Feed_Synchronization-|Optimize Start Menu Cache Files-)')
                if ($userMatch -or $pathMatch -or $cmdRefMatch) {
                    $matchedTasks += [ordered]@{
                        TaskName          = $t.TaskName
                        TaskPath          = $t.TaskPath
                        State             = "$($t.State)"
                        RunAsUser         = $userId
                        LogonType         = $logonType
                        StoresPassword    = (($logonType -eq "Password") -or $cmdRefMatch)
                        IsSystemNoise     = $isSystemNoise
                        ReferencesProfile = $pathMatch
                        Actions           = $joinedAction
                    }
                }
            }
        } else {
            Write-Warn "此系統無 Get-ScheduledTask Cmdlet，改以 schtasks 簡易掃描..."
            $csv = schtasks /query /fo CSV /v 2>$null | ConvertFrom-Csv
            foreach ($row in $csv) {
                if ($row.TaskName -notlike "\Microsoft\*") {
                    $totalTasksScanned++
                    if (Test-AccountMatch -Candidate $row.'Run As User' -Target $Target) {
                        $matchedTasks += [ordered]@{
                            TaskName       = $row.TaskName
                            TaskPath       = ""
                            State          = $row.Status
                            RunAsUser      = $row.'Run As User'
                            LogonType      = "Unknown (schtasks)"
                            StoresPassword = $true
                            IsSystemNoise  = $false
                            Actions        = (Protect-SensitiveText $row.'Task To Run')
                        }
                    }
                }
            }
        }
    } catch {
        Write-Warn "盤點工作排程器失敗: $($_.Exception.Message)"
    }

    return [ordered]@{
        TotalTasksScanned = $totalTasksScanned
        MatchedTasks      = $matchedTasks
        ReferencedScripts = $referencedScripts
    }
}

#endregion

#region 5. COM+ 元件、自動登入、認證管理員與網路磁碟機

function Get-ComPlusAndLogonDependencies {
    param([string]$Target)
    Write-Step "盤點 COM+ 應用程式、Winlogon 自動登入、認證管理員與網路磁碟機..."

    # COM+
    $comApps = @()
    try {
        $catalog = New-Object -ComObject COMAdmin.COMAdminCatalog -ErrorAction Stop
        $apps = $catalog.GetCollection("Applications")
        $apps.Populate()
        foreach ($app in $apps) {
            $id = $app.Value("Identity")
            if (Test-AccountMatch -Candidate $id -Target $Target) {
                $comApps += [ordered]@{
                    ApplicationName = $app.Name
                    Identity        = $id
                }
            }
        }
    } catch {
        # 部分 Core Server 無 COM+，靜默忽略
    }

    # Winlogon AutoAdminLogon
    $autoLogon = $null
    try {
        $wl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction Stop
        if ($wl.AutoAdminLogon -eq "1" -or (Test-AccountMatch -Candidate $wl.DefaultUserName -Target $Target)) {
            $autoLogon = [ordered]@{
                AutoAdminLogon    = $wl.AutoAdminLogon
                DefaultUserName   = $wl.DefaultUserName
                DefaultDomainName = $wl.DefaultDomainName
                UsesTarget        = (Test-AccountMatch -Candidate $wl.DefaultUserName -Target $Target)
            }
        }
    } catch {}

    # Credential Manager (cmdkey /list)
    $storedCreds = @()
    try {
        $cmdkeyOut = cmdkey /list 2>$null
        $currentTarget = ""
        foreach ($line in $cmdkeyOut) {
            if ($line -match '^\s*(Target|目標)\s*:\s*(.+)$') {
                $currentTarget = $Matches[2].Trim()
            } elseif ($line -match '^\s*(User|使用者)\s*:\s*(.+)$') {
                $credUser = $Matches[2].Trim()
                if (Test-AccountMatch -Candidate $credUser -Target $Target) {
                    $storedCreds += [ordered]@{
                        Target = $currentTarget
                        User   = $credUser
                    }
                }
            }
        }
    } catch {}

    # 永久網路磁碟機 (目前登入者 + 所有已載入 HKEY_USERS)
    $mappedDrives = @()
    try {
        if (Test-Path "Registry::HKEY_USERS") {
            Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | ForEach-Object {
                $netPath = Join-Path $_.PSPath "Network"
                if (Test-Path $netPath) {
                    Get-ChildItem $netPath -ErrorAction SilentlyContinue | ForEach-Object {
                        $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                        if ($props -and $props.RemotePath) {
                            $mappedDrives += [ordered]@{
                                Drive      = $_.PSChildName
                                RemotePath = $props.RemotePath
                                UserName   = $props.UserName
                                UsesTarget = (Test-AccountMatch -Candidate "$($props.UserName)" -Target $Target)
                            }
                        }
                    }
                }
            }
        }
    } catch {}

    # ODBC System DSN (64-bit 與 32-bit 檢查是否有綁定目標帳號)
    $odbcSystemMatches = @()
    foreach ($odbcRoot in @("HKLM:\SOFTWARE\ODBC\ODBC.INI", "HKLM:\SOFTWARE\WOW6432Node\ODBC\ODBC.INI")) {
        if (Test-Path $odbcRoot) {
            Get-ChildItem $odbcRoot -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -ne "ODBC Data Sources" } | ForEach-Object {
                $props = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
                $dsnUser = if ($props.LastUser) { "$($props.LastUser)" } elseif ($props.UID) { "$($props.UID)" } else { "" }
                if (Test-AccountMatch -Candidate $dsnUser -Target $Target) {
                    $odbcSystemMatches += [ordered]@{
                        DsnName = $_.PSChildName
                        Server  = "$($props.Server)"
                        User    = $dsnUser
                    }
                }
            }
        }
    }

    return [ordered]@{
        ComPlusApps          = $comApps
        AutoAdminLogon       = $autoLogon
        CredentialManager    = $storedCreds
        PersistentNetDrives  = $mappedDrives
        OdbcSystemMatches    = $odbcSystemMatches
    }
}

#endregion

#region 6. MSSQL Server 深入唯讀盤點 (Login / Job Owner / DB Owner / Proxies / Linked Server)

function Get-SqlServerDependencies {
    param(
        [string]$Target,
        [array]$AllSqlServices
    )
    $result = [ordered]@{
        SqlDetected     = ($AllSqlServices.Count -gt 0)
        InstancesAudited= @()
    }
    if (-not $result.SqlDetected) { return $result }

    Write-Step "偵測到 MSSQL 服務，嘗試唯讀盤點 SQL 內部相依 (Sysadmin / Job Owner / DB Owner / Proxies / Linked Server)..."
    $engineServices = @($AllSqlServices | Where-Object { $_.Name -eq "MSSQLSERVER" -or $_.Name -like "MSSQL`$*" })

    foreach ($svc in $engineServices) {
        $instanceName = if ($svc.Name -eq "MSSQLSERVER") { "localhost" } else { "localhost\$($svc.Name.Substring(6))" }
        $instReport = [ordered]@{
            InstanceName    = $instanceName
            ServiceState    = $svc.State
            ServiceAccount  = $svc.StartName
            Connected       = $false
            Error           = ""
            SysadminLogins  = @()
            TargetIsSysadmin= $false
            OtherSysadmins  = 0
            JobOwnersMatch  = @()
            DbOwnersMatch   = @()
            CredentialsMatch= @()
            LinkedServers   = @()
        }

        if ($svc.State -ne "Running") {
            $instReport.Error = "SQL 服務目前未啟動，略過資料庫內部查詢"
            $result.InstancesAudited += $instReport
            continue
        }

        try {
            $connStr = "Server=$instanceName;Database=master;Integrated Security=True;Connect Timeout=5;TrustServerCertificate=True;"
            $conn = New-Object System.Data.SqlClient.SqlConnection($connStr)
            $conn.Open()
            $instReport.Connected = $true

            $runQuery = {
                param($sql)
                $cmd = $conn.CreateCommand()
                $cmd.CommandText = $sql
                $cmd.CommandTimeout = 10
                $da = New-Object System.Data.SqlClient.SqlDataAdapter($cmd)
                $dt = New-Object System.Data.DataTable
                [void]$da.Fill($dt)
                return $dt
            }

            # 1. Sysadmin 成員
            $dtSys = & $runQuery @"
SELECT sp.name AS LoginName, sp.type_desc AS LoginType, sp.is_disabled AS IsDisabled
FROM sys.server_role_members srm
JOIN sys.server_principals sp ON srm.member_principal_id = sp.principal_id
JOIN sys.server_principals r ON srm.role_principal_id = r.principal_id
WHERE r.name = 'sysadmin'
"@
            foreach ($r in $dtSys.Rows) {
                $isMatch = Test-AccountMatch -Candidate $r.LoginName -Target $Target
                if ($isMatch) { $instReport.TargetIsSysadmin = $true }
                if (-not $isMatch -and -not $r.IsDisabled -and $r.LoginName -notlike "NT SERVICE\*" -and $r.LoginName -notlike "NT AUTHORITY\*") {
                    $instReport.OtherSysadmins++
                }
                $instReport.SysadminLogins += [ordered]@{
                    LoginName  = "$($r.LoginName)"
                    LoginType  = "$($r.LoginType)"
                    IsDisabled = [bool]$r.IsDisabled
                    IsTarget   = $isMatch
                }
            }

            # 2. SQL Agent Job Owner
            try {
                $dtJobs = & $runQuery @"
SELECT j.name AS JobName, j.enabled AS Enabled, SUSER_SNAME(j.owner_sid) AS OwnerName
FROM msdb.dbo.sysjobs j
"@
                foreach ($r in $dtJobs.Rows) {
                    if (Test-AccountMatch -Candidate "$($r.OwnerName)" -Target $Target) {
                        $instReport.JobOwnersMatch += [ordered]@{
                            JobName   = "$($r.JobName)"
                            Enabled   = [bool]$r.Enabled
                            OwnerName = "$($r.OwnerName)"
                        }
                    }
                }
            } catch {}

            # 3. Database Owner
            $dtDbs = & $runQuery "SELECT name AS DbName, SUSER_SNAME(owner_sid) AS OwnerName FROM sys.databases WHERE database_id > 4"
            foreach ($r in $dtDbs.Rows) {
                if (Test-AccountMatch -Candidate "$($r.OwnerName)" -Target $Target) {
                    $instReport.DbOwnersMatch += [ordered]@{
                        DbName    = "$($r.DbName)"
                        OwnerName = "$($r.OwnerName)"
                    }
                }
            }

            # 4. SQL Credentials (用於 SQL Agent Proxy / SSIS)
            $dtCreds = & $runQuery "SELECT name AS CredentialName, credential_identity AS IdentityName FROM sys.credentials"
            foreach ($r in $dtCreds.Rows) {
                if (Test-AccountMatch -Candidate "$($r.IdentityName)" -Target $Target) {
                    $instReport.CredentialsMatch += [ordered]@{
                        CredentialName = "$($r.CredentialName)"
                        IdentityName   = "$($r.IdentityName)"
                    }
                }
            }

            # 5. Linked Servers
            $dtLinked = & $runQuery @"
SELECT s.name AS ServerName, s.data_source AS DataSource, ll.uses_self_credential AS UsesSelfCred, ll.remote_name AS RemoteName
FROM sys.servers s
LEFT JOIN sys.linked_logins ll ON s.server_id = ll.server_id
WHERE s.is_linked = 1
"@
            foreach ($r in $dtLinked.Rows) {
                $remote = "$($r.RemoteName)"
                if ([bool]$r.UsesSelfCred -or (Test-AccountMatch -Candidate $remote -Target $Target)) {
                    $instReport.LinkedServers += [ordered]@{
                        ServerName   = "$($r.ServerName)"
                        DataSource   = "$($r.DataSource)"
                        UsesSelfCred = [bool]$r.UsesSelfCred
                        RemoteName   = $remote
                    }
                }
            }

            $conn.Close()
        } catch {
            $instReport.Error = "無法以整合驗證連線 SQL 查詢 (請確認執行者具 sysadmin 權限): $($_.Exception.Message)"
            Write-Warn "SQL 執行個體 [$instanceName] 查詢失敗: $($_.Exception.Message)"
        }

        $result.InstancesAudited += $instReport
    }

    return $result
}

#endregion

#region 7. 登入紀錄 (4624/4625)、深層常駐程式、SMB 共用與變更後覆核

function Get-ExternalLogonHistory {
    param(
        [string]$Target,
        [int]$LookbackDays
    )
    Write-Step "分析過去 $LookbackDays 天登入成功 (4624) 與登入失敗 (4625) 紀錄..."
    $summary = [ordered]@{
        LookbackDays             = $LookbackDays
        TotalEvents              = 0
        BackgroundAutoLogonCount = 0
        BackgroundAutoLogons     = @()
        ExternalIPs              = @()
        GroupedLogons            = @()
        FailedTotalEvents        = 0
        FailedExternalIPs        = @()
        GroupedFailedLogons      = @()
        Note                     = ""
        FailedNote               = ""
    }

    if (-not (Test-IsAdmin)) {
        $summary.Note = "非系統管理員權限執行，無法讀取 Security Event Log"
        return $summary
    }

    $msAgo = [int64]$LookbackDays * 24 * 60 * 60 * 1000
    $escapedTarget = [System.Security.SecurityElement]::Escape($Target)

    # Event ID 4624 (登入成功)
    try {
        $xpath = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $msAgo]] and EventData[Data[@Name='TargetUserName']='$escapedTarget']]"
        $events = Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents 4000 -ErrorAction Stop

        $buckets = @{}
        $extIpSet = @{}

        foreach ($ev in $events) {
            $summary.TotalEvents++
            [xml]$evXml = $ev.ToXml()
            $data = @{}
            foreach ($d in $evXml.Event.EventData.Data) {
                $data[$d.Name] = $d.'#text'
            }

            $lt = $data['LogonType']
            $ip = if ([string]::IsNullOrWhiteSpace($data['IpAddress'])) { "-" } else { $data['IpAddress'].Trim() }
            $ws = if ([string]::IsNullOrWhiteSpace($data['WorkstationName'])) { "-" } else { $data['WorkstationName'].Trim() }
            $proc = if ([string]::IsNullOrWhiteSpace($data['ProcessName'])) { "-" } else { [System.IO.Path]::GetFileName($data['ProcessName']) }

            if ($ip -notin @("-", "::1", "127.0.0.1", "0.0.0.0")) {
                $extIpSet[$ip] = $true
            }

            # LogonType 4(批次排程)、5(Windows服務)、8(網路明文驗證) 為系統背景自動使用密碼的關鍵鐵證
            if ($lt -in @("4", "5", "8")) {
                $summary.BackgroundAutoLogonCount++
            }

            $key = "$lt|$ip|$ws|$proc"
            if (-not $buckets.ContainsKey($key)) {
                $buckets[$key] = [ordered]@{
                    LogonType       = (Get-LogonTypeName $lt)
                    LogonTypeCode   = $lt
                    SourceIP        = $ip
                    WorkstationName = $ws
                    ProcessName     = $proc
                    Count           = 0
                    LastSeen        = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                }
            }
            $buckets[$key].Count++
        }

        $summary.ExternalIPs = @($extIpSet.Keys | Sort-Object)
        $summary.GroupedLogons = @($buckets.Values | Sort-Object -Property { $_['Count'] } -Descending | Select-Object -First 40)
        $summary.BackgroundAutoLogons = @($buckets.Values | Where-Object { $_.LogonTypeCode -in @("4", "5", "8") })
    } catch {
        if ($_.Exception.Message -match "No events were found|找不到任何事件") {
            $summary.Note = "過去 $LookbackDays 天內無此帳號的 Event ID 4624 成功登入紀錄"
        } else {
            $summary.Note = "讀取 4624 Security Log 發生例外: $($_.Exception.Message)"
            Write-Warn $summary.Note
        }
    }

    # Event ID 4625 (登入失敗 — 偵測暴力猜密攻擊或改密後漏改的隱藏服務)
    try {
        $xpathFail = "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $msAgo]] and EventData[Data[@Name='TargetUserName']='$escapedTarget']]"
        $failEvents = Get-WinEvent -LogName Security -FilterXPath $xpathFail -MaxEvents 2000 -ErrorAction Stop

        $fBuckets = @{}
        $fIpSet = @{}
        foreach ($ev in $failEvents) {
            $summary.FailedTotalEvents++
            [xml]$evXml = $ev.ToXml()
            $data = @{}
            foreach ($d in $evXml.Event.EventData.Data) {
                $data[$d.Name] = $d.'#text'
            }

            $lt = $data['LogonType']
            $ip = if ([string]::IsNullOrWhiteSpace($data['IpAddress'])) { "-" } else { $data['IpAddress'].Trim() }
            $ws = if ([string]::IsNullOrWhiteSpace($data['WorkstationName'])) { "-" } else { $data['WorkstationName'].Trim() }
            $reason = Get-LogonFailureReason -SubStatus $data['SubStatus'] -Status $data['Status']

            if ($ip -notin @("-", "::1", "127.0.0.1", "0.0.0.0")) {
                $fIpSet[$ip] = $true
            }

            $key = "$lt|$ip|$ws|$reason"
            if (-not $fBuckets.ContainsKey($key)) {
                $fBuckets[$key] = [ordered]@{
                    LogonType       = (Get-LogonTypeName $lt)
                    SourceIP        = $ip
                    WorkstationName = $ws
                    FailureReason   = $reason
                    Count           = 0
                    LastSeen        = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                }
            }
            $fBuckets[$key].Count++
        }

        $summary.FailedExternalIPs = @($fIpSet.Keys | Sort-Object)
        $summary.GroupedFailedLogons = @($fBuckets.Values | Sort-Object -Property { $_['Count'] } -Descending | Select-Object -First 30)
    } catch {
        if ($_.Exception.Message -match "No events were found|找不到任何事件") {
            $summary.FailedNote = "過去 $LookbackDays 天內無此帳號的 Event ID 4625 登入失敗紀錄"
        } else {
            $summary.FailedNote = "讀取 4625 Security Log 發生例外: $($_.Exception.Message)"
        }
    }

    return $summary
}

function Get-RuntimeAndShareDependencies {
    param([string]$Target)
    Write-Step "盤點目標帳號桌面常駐程式、使用中 RDP 工作階段、開機自動啟動與 SMB 共用權限..."

    $result = [ordered]@{
        RunningNonSystemProcesses = @()
        ActiveRdpSessions         = @()
        TargetHasActiveSession    = $false
        StartupItems              = @()
        SmbSharesDirectToTarget   = @()
    }

    # 1. 正在以目標帳號執行的非系統常駐程式 (抓 ERP / 轉檔 / 背景視窗；高速實作 < 1 秒)
    $ignoreProcs = @(
        "csrss.exe","dwm.exe","sihost.exe","taskhostw.exe","explorer.exe","ctfmon.exe",
        "conhost.exe","runtimebroker.exe","shellexperiencehost.exe","startmenuexperiencehost.exe",
        "searchui.exe","searchapp.exe","fontdrvhost.exe","textinputhost.exe","dllhost.exe",
        "svchost.exe","wmiprvse.exe","powershell.exe","pwsh.exe","cmd.exe","rdpclip.exe",
        "taskmgr.exe","mmc.exe","notepad.exe","msedge.exe","chrome.exe","iexplore.exe",
        "applicationframehost.exe","smartscreen.exe","winlogon.exe","lsass.exe",
        "csrss","dwm","sihost","taskhostw","explorer","ctfmon","conhost","runtimebroker",
        "shellexperiencehost","startmenuexperiencehost","searchui","searchapp","fontdrvhost",
        "textinputhost","dllhost","svchost","wmiprvse","powershell","pwsh","cmd","rdpclip",
        "taskmgr","mmc","notepad","msedge","chrome","iexplore","applicationframehost",
        "smartscreen","winlogon","lsass","system","idle","registry","smss","services","wininit"
    )
    try {
        $usedFastPath = $false
        if (Test-IsAdmin) {
            try {
                $gProcs = Get-Process -IncludeUserName -ErrorAction Stop
                $usedFastPath = $true
                foreach ($gp in $gProcs) {
                    if ($ignoreProcs -contains $gp.ProcessName.ToLower()) { continue }
                    if (Test-AccountMatch -Candidate $gp.UserName -Target $Target) {
                        $exePath = "(無法讀取路徑)"
                        try { if ($gp.Path) { $exePath = $gp.Path } } catch {}
                        $result.RunningNonSystemProcesses += [ordered]@{
                            ProcessId   = $gp.Id
                            Name        = "$($gp.ProcessName).exe"
                            Owner       = $gp.UserName
                            Path        = $exePath
                            CommandLine = if ($gp.MainWindowTitle) { "視窗標題: $($gp.MainWindowTitle)" } else { "(背景常駐執行中)" }
                        }
                    }
                }
            } catch {}
        }
        if (-not $usedFastPath) {
            # 僅針對互動工作階段 (SessionId > 0) 查詢，避免掃描上百個系統服務導致延遲
            $procs = Get-CimInstance Win32_Process -Filter "SessionId > 0" -ErrorAction Stop
            foreach ($p in $procs) {
                if ($ignoreProcs -contains $p.Name.ToLower()) { continue }
                try {
                    $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
                    if ($owner -and $owner.ReturnValue -eq 0 -and ($owner.User -ieq $Target)) {
                        $result.RunningNonSystemProcesses += [ordered]@{
                            ProcessId   = $p.ProcessId
                            Name        = $p.Name
                            Owner       = "$($owner.Domain)\$($owner.User)"
                            Path        = if ($p.ExecutablePath) { $p.ExecutablePath } else { "(無法讀取路徑)" }
                            CommandLine = (Protect-SensitiveText $p.CommandLine)
                        }
                    }
                } catch {}
            }
        }
    } catch {
        Write-Warn "盤點執行中處理程序失敗: $($_.Exception.Message)"
    }

    # 2. 使用中 / 斷線中 (Disconnected) RDP 工作階段
    try {
        $qwOut = qwinsta 2>$null
        foreach ($line in ($qwOut | Select-Object -Skip 1)) {
            $trim = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trim)) { continue }
            if ($trim -match '^>?(?<sess>\S+)\s+(?<user>\S+)\s+(?<id>\d+)\s+(?<state>\S+)') {
                $u = $Matches['user']
                $isMatch = ($u -ieq $Target)
                if ($isMatch) { $result.TargetHasActiveSession = $true }
                $result.ActiveRdpSessions += [ordered]@{
                    SessionName = $Matches['sess']
                    UserName    = $u
                    SessionId   = $Matches['id']
                    State       = $Matches['state']
                    IsTarget    = $isMatch
                }
            } elseif ($trim -match '^(?<sess>\S+)\s+(?<id>\d+)\s+(?<state>Disc|Disconnected)') {
                # 無使用者欄時忽略
            }
        }
    } catch {}

    # 3. 開機自動啟動項目 (目標帳號個人 Startup 資料夾與 Registry Run)
    $userStartup = "C:\Users\$Target\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    if (Test-Path $userStartup) {
        Get-ChildItem -Path $userStartup -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" } | ForEach-Object {
            $result.StartupItems += [ordered]@{
                Location = "個人 Startup ($Target)"
                Name     = $_.Name
                Target   = $_.FullName
            }
        }
    }
    if ($env:USERNAME -ieq $Target) {
        foreach ($regPath in @("HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce")) {
            if (Test-Path $regPath) {
                $props = Get-ItemProperty $regPath -ErrorAction SilentlyContinue
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notlike "PS*") {
                        $result.StartupItems += [ordered]@{
                            Location = $regPath
                            Name     = $p.Name
                            Target   = (Protect-SensitiveText "$($p.Value)")
                        }
                    }
                }
            }
        }
    }

    # 4. SMB 共用資料夾專屬權限 (檢查是否直接授權給個人帳號而非 Administrators 群組)
    if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
        try {
            $shares = Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notlike "*$" }
            foreach ($sh in $shares) {
                $acls = Get-SmbShareAccess -Name $sh.Name -ErrorAction SilentlyContinue
                foreach ($acl in $acls) {
                    if (Test-AccountMatch -Candidate $acl.AccountName -Target $Target) {
                        $result.SmbSharesDirectToTarget += [ordered]@{
                            ShareName   = $sh.Name
                            Path        = $sh.Path
                            AccountName = $acl.AccountName
                            AccessRight = "$($acl.AccessRight)"
                            AccessType  = "$($acl.AccessControlType)"
                        }
                    }
                }
            }
        } catch {}
    }

    return $result
}

function Get-PostChangeHealthCheck {
    param(
        [string]$Target,
        [int]$Hours,
        [hashtable]$SysInfo
    )
    Write-Step "執行變更後健康覆核 (-PostCheck，檢查近 $Hours 小時密碼更新、自動啟動服務狀態與 4625 抓漏)..."
    $check = [ordered]@{
        Enabled                = $true
        LookbackHours          = $Hours
        PasswordRecentlyChanged= $false
        PasswordAgeHours       = $null
        StoppedAutoServices    = @()
        RecentFailedLogons4625 = @()
        OverallHealthy         = $true
    }

    if ($SysInfo.TargetAccountDetail -and $null -ne $SysInfo.TargetAccountDetail.PasswordAgeDays) {
        $ageHrs = [math]::Round($SysInfo.TargetAccountDetail.PasswordAgeDays * 24, 1)
        $check.PasswordAgeHours = $ageHrs
        $check.PasswordRecentlyChanged = ($ageHrs -le $Hours)
    }

    # 檢查所有自動啟動服務目前是否都在 Running (排除常見 Windows 觸發型延遲服務)
    $ignoreAutoStopped = @(
        "sppsvc","MapsBroker","RemoteRegistry","WbioSrvc","CDPSvc","DoSvc","wuauserv",
        "TrustedInstaller","edgeupdate","gupdate","GoogleUpdaterService","Tiledatamodelsvc",
        "ShellHWDetection","SysMain","WSearch"
    )
    try {
        $autoSvcs = Get-CimInstance Win32_Service -Filter "StartMode='Auto'" -ErrorAction Stop
        foreach ($s in $autoSvcs) {
            if ($s.State -ne "Running" -and ($ignoreAutoStopped -notcontains $s.Name) -and ($s.Name -notlike "clr_optimization*") -and ($s.Name -notlike "cbdhsvc*") -and ($s.Name -notlike "OneSyncSvc*") -and ($s.Name -notlike "CDPUserSvc*")) {
                $check.StoppedAutoServices += [ordered]@{
                    Name        = $s.Name
                    DisplayName = $s.DisplayName
                    StartName   = $s.StartName
                    State       = $s.State
                    IsCritical  = ($s.Name -match '(?i)^(MSSQL|SQLSERVERAGENT|W3SVC|IISADMIN|ReportServer|MSOLAP|MsDtsServer)')
                }
            }
        }
    } catch {}

    # 檢查近 N 小時 4625 登入失敗
    if (Test-IsAdmin) {
        try {
            $msAgo = [int64]$Hours * 60 * 60 * 1000
            $escapedTarget = [System.Security.SecurityElement]::Escape($Target)
            $xpath = "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $msAgo]] and EventData[Data[@Name='TargetUserName']='$escapedTarget']]"
            $evs = Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents 200 -ErrorAction Stop
            foreach ($ev in $evs) {
                [xml]$x = $ev.ToXml()
                $d = @{}
                foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $check.RecentFailedLogons4625 += [ordered]@{
                    Time          = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                    SourceIP      = if ($d['IpAddress']) { $d['IpAddress'] } else { "-" }
                    Workstation   = if ($d['WorkstationName']) { $d['WorkstationName'] } else { "-" }
                    LogonType     = (Get-LogonTypeName $d['LogonType'])
                    FailureReason = (Get-LogonFailureReason -SubStatus $d['SubStatus'] -Status $d['Status'])
                }
            }
        } catch {}
    }

    if (@($check.StoppedAutoServices).Count -gt 0 -or @($check.RecentFailedLogons4625).Count -gt 0) {
        $check.OverallHealthy = $false
    }

    return $check
}

function Get-DisableAccountPitfalls {
    param([string]$Target)
    Write-Step "盤點停用帳號隱藏地雷 (個人目錄腳本、SSH 金鑰、ODBC User DSN、個人憑證)..."

    $profilePath = "C:\Users\$Target"
    $profileExists = Test-Path $profilePath
    $profileFindings = [ordered]@{
        ProfilePath          = $profilePath
        Exists               = $profileExists
        HasSshKeys           = $false
        DesktopOrDocScripts  = @()
        OdbcUserDsns         = @()
        CurrentUserCertCount = 0
        CertNote             = ""
    }

    if ($profileExists) {
        $sshDir = Join-Path $profilePath ".ssh"
        if (Test-Path $sshDir) {
            $sshFiles = Get-ChildItem -Path $sshDir -File -ErrorAction SilentlyContinue
            if ($sshFiles.Count -gt 0) { $profileFindings.HasSshKeys = $true }
        }
        foreach ($sub in @("Desktop", "Documents")) {
            $subPath = Join-Path $profilePath $sub
            if (Test-Path $subPath) {
                $scripts = Get-ChildItem -Path $subPath -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in @(".ps1", ".bat", ".cmd", ".vbs", ".py", ".pfx", ".pem", ".key", ".rdp") } |
                    Select-Object -First 20
                foreach ($f in $scripts) {
                    $profileFindings.DesktopOrDocScripts += $f.FullName
                }
            }
        }
    }

    # 檢查目前使用者的 ODBC User DSN 與個人憑證 (若剛好是用目標帳號執行時特別準確)
    if ($env:USERNAME -ieq $Target) {
        try {
            $dsnPath = "HKCU:\Software\ODBC\ODBC.INI\ODBC Data Sources"
            if (Test-Path $dsnPath) {
                $props = Get-ItemProperty $dsnPath
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notlike "PS*") {
                        $profileFindings.OdbcUserDsns += "$($p.Name) ($($p.Value))"
                    }
                }
            }
        } catch {}

        try {
            $certs = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue
            $profileFindings.CurrentUserCertCount = @($certs).Count
        } catch {}
    } else {
        $profileFindings.CertNote = "目前執行者為 $($env:USERNAME) 而非 $Target，請額外留意 $Target 的個人憑證存放區與 ODBC User DSN。"
    }

    return $profileFindings
}

#endregion

#region 8. 設定檔與腳本關鍵字掃描 (自動脫敏，交給 AI 判讀誤報)

function Get-ConfigAndScriptReferences {
    param(
        [string]$Target,
        [string[]]$IisPaths,
        [string[]]$TaskScripts,
        [string[]]$ServiceDirs,
        [string[]]$ExtraPaths
    )
    Write-Step "自動掃描 IIS 站台、排程腳本與第三方服務目錄的設定檔/腳本 (已啟用密碼自動脫敏)..."
    $allowedExt = @(".config", ".json", ".xml", ".ini", ".env", ".ps1", ".bat", ".cmd", ".vbs", ".py", ".conf", ".yaml", ".yml")
    $findings = @()
    $scannedFiles = @{}

    $searchDirs = @()
    if (Test-Path "C:\inetpub\wwwroot") { $searchDirs += "C:\inetpub\wwwroot" }
    foreach ($p in $IisPaths) {
        if ((Test-Path $p) -and ($searchDirs -notcontains $p)) { $searchDirs += $p }
    }
    foreach ($p in $ServiceDirs) {
        if ((Test-Path $p) -and ($searchDirs -notcontains $p)) { $searchDirs += $p }
    }
    foreach ($p in $ExtraPaths) {
        if ((Test-Path $p) -and ($searchDirs -notcontains $p)) { $searchDirs += $p }
    }

    $candidateFiles = @()
    foreach ($sf in $TaskScripts) {
        if ((Test-Path $sf) -and (-not $scannedFiles.ContainsKey($sf))) {
            $scannedFiles[$sf] = $true
            $candidateFiles += (Get-Item $sf -ErrorAction SilentlyContinue)
        }
    }

    # 掃描目錄 (單檔 < 1MB，單目錄最多 120 檔，總上限 450 檔，兼顧深度與正式機低負載)
    foreach ($dir in $searchDirs) {
        if ($candidateFiles.Count -ge 450) { break }
        try {
            $files = Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { ($allowedExt -contains $_.Extension.ToLower()) -and ($_.Length -lt 1048576) } |
                Select-Object -First 120
            foreach ($f in $files) {
                if ($candidateFiles.Count -ge 450) { break }
                if (-not $scannedFiles.ContainsKey($f.FullName)) {
                    $scannedFiles[$f.FullName] = $true
                    $candidateFiles += $f
                }
            }
        } catch {}
    }

    $escapedTarget = [regex]::Escape($Target)
    $regexPattern = "(?i)(\b$escapedTarget\b|C:\\Users\\$escapedTarget\\|<identity[^>]*impersonate\s*=\s*""true"")"

    foreach ($file in $candidateFiles) {
        if ($findings.Count -ge 60) { break }
        try {
            $matches = Select-String -Path $file.FullName -Pattern $regexPattern -ErrorAction SilentlyContinue | Select-Object -First 5
            foreach ($m in $matches) {
                $matchType = if ($m.Line -match '(?i)<identity[^>]*impersonate\s*=\s*"true"') { "ASP.NET Impersonate" } else { "帳號或路徑參照" }
                $findings += [ordered]@{
                    FilePath         = $file.FullName
                    LineNumber       = $m.LineNumber
                    MatchType        = $matchType
                    SanitizedSnippet = (Protect-SensitiveText $m.Line.Trim())
                }
            }
        } catch {}
    }

    return [ordered]@{
        ScannedDirs       = $searchDirs
        TotalFilesScanned = $candidateFiles.Count
        Findings          = $findings
    }
}

#endregion

#region 9. 呼叫 Gemini API 進行深度風險分析

function Invoke-GeminiAnalysis {
    param(
        [hashtable]$AuditData,
        [string]$ApiKey,
        [string]$Model
    )
    Write-Step "正在將脫敏後的盤點資料傳送至 Gemini ($Model) 進行風險判讀與 SOP 生成..."

    $auditJson = $AuditData | ConvertTo-Json -Depth 8 -Compress

    $systemPrompt = @"
你是一位資深的 Windows Server 系統架構師與 ISO 27001 資安稽核顧問。
請根據使用者提供的「Windows Server 帳號相依性盤點 JSON 資料」（所有密碼皆已脫敏），以繁體中文（台灣慣用語）進行深度判讀，幫助系統管理員避免在「1. 更換目標帳號密碼」或「2. 停用目標帳號並切換為新管理者帳號」時造成任何線上服務中斷。

請務必嚴格回傳純 JSON 格式（不要包含 markdown ```json 圍欄），結構必須完全符合以下 schema：
{
  "overall_risk_level": "高 | 中 | 低",
  "executive_summary": "2-4 句總結這台主機目前改密碼與停用帳號的風險概況，以及帳號密碼原則合規現況",
  "account_policy_compliance": [
    {
      "status": "合規 | 建議改善 | 不合規-高風險",
      "check_item": "例如：管理者數量與備援、密碼上次更換天數、密碼永不過期設定、密碼最短長度、密碼複雜度、帳戶鎖定閾值、內建 Administrator 更名狀態",
      "current_value": "從盤點資料讀到的目前數值",
      "iso27001_advice": "對照 ISO 27001 實務的建議調整值或說明"
    }
  ],
  "password_change_impacts": [
    {
      "severity": "紅燈-立即中斷 | 黃燈-重啟後中斷 | 綠燈-低風險確認",
      "category": "IIS / Windows服務 / MSSQL / 工作排程 / COM+ / 設定檔腳本 / 其他",
      "item_name": "具體項目名稱",
      "timing": "改密碼當下立即中斷 / 集區回收或重開機時中斷 / 下次排程觸發時失敗",
      "action_required": "具體要到哪裡改、怎麼改的精準操作提醒"
    }
  ],
  "disable_account_impacts": [
    {
      "severity": "紅燈-極高風險 | 黃燈-中風險 | 綠燈-低風險確認",
      "category": "SQL權限與Owner / 本機管理者備援 / 外部系統連線 / 家目錄與憑證 / 腳本寫死路徑",
      "item_name": "具體項目名稱",
      "risk_reason": "為什麼停用該帳號會導致服務中斷或鎖死系統",
      "action_required": "停用前必須先完成的移轉步驟"
    }
  ],
  "external_access_alerts": [
    {
      "source_ip": "IP 位址或來源主機",
      "logon_type": "登入類型",
      "analysis": "推測這可能是什麼外部系統（如備份主機、監控、跳板機、SMB共用）及變更前確認方式"
    }
  ],
  "script_config_review": [
    {
      "file_path": "檔案路徑與行號",
      "verdict": "真實相依-需修改 | 疑似硬編碼-請人工確認 | 高度可能為誤報/註解",
      "reason": "根據脫敏片段判斷的理由"
    }
  ],
  "step_by_step_sop": [
    "步驟 1：...",
    "步驟 2：..."
  ],
  "iso27001_long_term_advice": [
    "長期治本建議 1（例如改用 ApplicationPoolIdentity、NT SERVICE、gMSA 達到服務與管理員帳號分離）"
  ]
}
如果某個陣列沒有發現任何項目，請回傳空陣列 []，不要憑空編造資料。
"@

    $requestObj = @{
        systemInstruction = @{
            parts = @(
                @{ text = $systemPrompt }
            )
        }
        contents = @(
            @{
                role = "user"
                parts = @(
                    @{ text = "以下是這台 Windows Server 的唯讀盤點結果 JSON，請開始分析：`n$auditJson" }
                )
            }
        )
        generationConfig = @{
            temperature = 0.2
            responseMimeType = "application/json"
        }
    }

    $bodyJson = $requestObj | ConvertTo-Json -Depth 10
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($bodyJson)
    # 資安加固：API Key 改由 HTTP Header (x-goog-api-key) 傳遞，絕不放入 URL 避免被公司 Proxy/防火牆 URL Log 記錄
    $uri = "https://generativelanguage.googleapis.com/v1beta/models/${Model}:generateContent"

    try {
        # 使用 HttpWebRequest 確保 Windows PowerShell 5.1 完整保留 UTF-8 中文編碼不亂碼
        $req = [System.Net.HttpWebRequest]::Create($uri)
        $req.Method = "POST"
        $req.ContentType = "application/json; charset=utf-8"
        $req.Headers.Add("x-goog-api-key", $ApiKey)
        $req.Timeout = 90000
        $req.ContentLength = $bodyBytes.Length

        $reqStream = $req.GetRequestStream()
        $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
        $reqStream.Close()

        $resp = $req.GetResponse()
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        $respText = $reader.ReadToEnd()
        $reader.Close()
        $resp.Close()

        $respObj = $respText | ConvertFrom-Json
        $rawText = $respObj.candidates[0].content.parts[0].text
        # 防呆移除可能殘留的 markdown 圍欄
        $cleanJson = $rawText.Trim() -replace '^```json\s*', '' -replace '\s*```$', ''
        $parsed = $cleanJson | ConvertFrom-Json
        Write-Ok "Gemini AI 分析完成！"
        return $parsed
    } catch [System.Net.WebException] {
        $errDetail = $_.Exception.Message
        if ($_.Exception.Response) {
            try {
                $er = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream(), [System.Text.Encoding]::UTF8)
                $errDetail = $er.ReadToEnd()
                $er.Close()
            } catch {}
        }
        Write-Warn "呼叫 Gemini API 失敗，將降級為純本機盤點報告。錯誤訊息: $errDetail"
        return $null
    } catch {
        Write-Warn "解析 Gemini 回傳結果失敗，將降級為純本機盤點報告。錯誤訊息: $($_.Exception.Message)"
        return $null
    }
}

#endregion

#region 10. 本機規則判別引擎與正式稽核風格 HTML 報告

function Get-LocalVerdictSummary {
    param([hashtable]$AuditData)
    $sys   = $AuditData.SystemInfo
    $svc   = $AuditData.Services
    $iis   = $AuditData.IIS
    $task  = $AuditData.ScheduledTasks
    $com   = $AuditData.ComPlusAndLogon
    $sql   = $AuditData.SqlServer
    $ev    = $AuditData.EventLog4624
    $pit   = $AuditData.DisableAccountPitfalls
    $cfgObj = $AuditData.ConfigScriptReferences
    $cfg   = if ($cfgObj -and $null -ne $cfgObj.Findings) { @($cfgObj.Findings) } else { @() }
    $target = $sys.TargetAccount

    # --- 1-A. 彙整「更換密碼」確定必須同步修改項目 ---
    $pwdActionItems = @()
    # --- 1-B. 彙整「掃描盲區與需人工 1 分鐘複核項目」(坦誠列出工具看不到或需人眼確認的地方，避免遺漏！) ---
    $pwdBlindSpots = @()

    foreach ($s in @($svc.MatchedServices)) {
        $pwdActionItems += [ordered]@{
            Category = if ($s.IsSqlServer) { "MSSQL 服務" } else { "Windows 服務" }
            Item     = "$($s.DisplayName) ($($s.Name))"
            Detail   = "執行身分：$($s.StartName)（狀態：$($s.State) / 啟動：$($s.StartMode)）"
            Timing   = "服務重啟或主機重開機時無法啟動"
            Action   = "開啟 services.msc → 該服務內容 →「登入」分頁，同步更新新密碼後重啟服務"
        }
    }
    foreach ($p in @($iis.AppPoolsUsingTarget)) {
        $pwdActionItems += [ordered]@{
            Category = "IIS 應用程式集區"
            Item     = $p.PoolName
            Detail   = "身分識別：$($p.UserName)"
            Timing   = "集區回收或重啟時站台將出現 HTTP 503"
            Action   = "開啟 IIS 管理員 → 應用程式集區 → 進階設定 → 身分識別，同步更新新密碼"
        }
    }
    foreach ($v in @($iis.VirtualDirsUsingTarget)) {
        $pwdActionItems += [ordered]@{
            Category = "IIS 站台連線身分"
            Item     = "$($v.SiteName) ($($v.VirtualPath))"
            Detail   = "實體路徑：$($v.PhysicalPath) / 帳號：$($v.UserName)"
            Timing   = "改密碼後存取站台立即出現權限驗證失敗"
            Action   = "IIS 管理員 → 該站台 → 基本設定 → 連線身分 (Connect As) 同步更新新密碼"
        }
    }
    foreach ($a in @($iis.AnonAuthUsingTarget)) {
        $pwdActionItems += [ordered]@{
            Category = "IIS 匿名驗證"
            Item     = $a.LocationPath
            Detail   = "綁定帳號：$($a.UserName)"
            Timing   = "改密碼後匿名存取將立即失敗"
            Action   = "IIS 管理員 → 驗證 → 匿名驗證 → 編輯特定使用者密碼（建議改用應用程式集區身分）"
        }
    }
    foreach ($sc in @($iis.SharedConfigUsingTarget)) {
        $pwdActionItems += [ordered]@{
            Category = "IIS 共用組態"
            Item     = $sc.Path
            Detail   = "連線帳號：$($sc.UserName)"
            Timing   = "IIS 重載設定或重啟後站台異常"
            Action   = "IIS 管理員 → 共用組態 → 同步更新存取密碼"
        }
    }
    foreach ($t in @($task.MatchedTasks)) {
        if ($t.StoresPassword -and (-not $t.IsSystemNoise)) {
            $pwdActionItems += [ordered]@{
                Category = "工作排程器"
                Item     = "$($t.TaskPath)$($t.TaskName)"
                Detail   = "執行身分：$($t.RunAsUser)（LogonType=$($t.LogonType)，已儲存密碼）"
                Timing   = "下次排程觸發時將執行失敗"
                Action   = "開啟工作排程器 → 該工作內容 → 重新輸入新密碼並儲存"
            }
        }
    }
    foreach ($c in @($com.ComPlusApps)) {
        $pwdActionItems += [ordered]@{
            Category = "COM+ 元件"
            Item     = $c.ApplicationName
            Detail   = "執行身分：$($c.Identity)"
            Timing   = "COM+ 元件重啟或主機重開機時失敗"
            Action   = "元件服務 (dcomcnfg) → COM+ 應用程式 → 身分識別分頁同步更新密碼"
        }
    }
    if ($com.AutoAdminLogon -and $com.AutoAdminLogon.AutoAdminLogon -eq "1" -and $com.AutoAdminLogon.UsesTarget) {
        $pwdActionItems += [ordered]@{
            Category = "Windows 自動登入"
            Item     = "Winlogon AutoAdminLogon"
            Detail   = "DefaultUserName=$($com.AutoAdminLogon.DefaultUserName)"
            Timing   = "主機重開機後無法自動登入桌面"
            Action   = "透過 netplwiz 或 Winlogon 登錄檔更新自動登入密碼（依 ISO 27001 建議關閉自動登入）"
        }
    }
    foreach ($cr in @($com.CredentialManager)) {
        $pwdActionItems += [ordered]@{
            Category = "認證管理員"
            Item     = $cr.Target
            Detail   = "已儲存使用者：$($cr.User)"
            Timing   = "下次存取該網路資源時驗證失敗"
            Action   = "控制台 → 認證管理員（或 cmdkey）更新密碼"
        }
    }
    foreach ($inst in @($sql.InstancesAudited)) {
        foreach ($scred in @($inst.CredentialsMatch)) {
            $pwdActionItems += [ordered]@{
                Category = "MSSQL Credential/Proxy"
                Item     = "$($inst.InstanceName) / $($scred.CredentialName)"
                Detail   = "對應身分：$($scred.IdentityName)"
                Timing   = "使用該 Proxy 的 SQL Agent Job / SSIS 執行時失敗"
                Action   = "於 SSMS → 安全性 → 認證，同步更新該 Credential 的密碼"
            }
        }
        if (-not $inst.Connected) {
            $pwdBlindSpots += [ordered]@{
                Area   = "MSSQL 資料庫內部 ($($inst.InstanceName))"
                Reason = "SQL 服務啟動帳號已確認不是 $target，但工具無法以整合驗證進入資料庫內部查詢 SQL Agent Proxy / Credential / Linked Server"
                HowTo  = "請 DBA 以 SSMS 登入檢查「安全性 → 認證」與「連結伺服器」是否曾手動寫死 $target 密碼（通常若 $target 連整合登入都無權限，風險極低）"
            }
        }
    }
    foreach ($md in @($com.PersistentNetDrives | Where-Object { $_.UsesTarget })) {
        $pwdActionItems += [ordered]@{
            Category = "永久網路磁碟機"
            Item     = "$($md.Drive): -> $($md.RemotePath)"
            Detail   = "連線使用者：$($md.UserName)"
            Timing   = "重開機或重新連線磁碟機時驗證失敗"
            Action   = "重新掛載網路磁碟機並更新儲存之密碼"
        }
    }
    foreach ($od in @($com.OdbcSystemMatches)) {
        $pwdBlindSpots += [ordered]@{
            Area   = "ODBC System DSN ($($od.DsnName))"
            Reason = "System DSN 紀錄之使用者為 $($od.User)（伺服器：$($od.Server)）"
            HowTo  = "開啟 ODBC 資料來源管理員確認該 DSN 是否使用 Windows 驗證或寫死密碼"
        }
    }
    foreach ($bg in @($ev.BackgroundAutoLogons)) {
        $pwdActionItems += [ordered]@{
            Category = "近 $($ev.LookbackDays) 天背景自動登入實證 (4624)"
            Item     = "$($bg.LogonType) / 來源：$($bg.SourceIP) / 程序：$($bg.ProcessName)"
            Detail   = "共 $($bg.Count) 次，最後發生：$($bg.LastSeen)"
            Timing   = "此類事件代表系統背景正自動使用 $target 密碼驗證，改密後極可能中斷"
            Action   = "請依來源 IP 與程序名稱追查對應服務、排程或 IIS 基本驗證並同步改密"
        }
    }
    foreach ($cf in $cfg) {
        $pwdBlindSpots += [ordered]@{
            Area   = "設定檔/腳本命中：$($cf.FilePath) (第 $($cf.LineNumber) 行)"
            Reason = "[$($cf.MatchType)] $($cf.SanitizedSnippet)"
            HowTo  = "請打開檔案花 10 秒確認該行是否為硬編碼密碼；若僅為註解或文字說明則不影響"
        }
    }
    if (@($ev.ExternalIPs).Count -gt 0) {
        $pwdBlindSpots += [ordered]@{
            Area   = "外部主機網路連線 (Event ID 4624)"
            Reason = "近 $($ev.LookbackDays) 天有 $(@($ev.ExternalIPs).Count) 個外部 IP 曾使用 $target 連線：$($ev.ExternalIPs -join '、')"
            HowTo  = "核對第 2 節登入來源表：若皆為 IT 人員電腦 (RDP/檔案共享)，不影響伺服器運作；若有備份主機 (如 Veeam) 或監控主機 (如 Zabbix/PRTG)，則須至該外部系統同步修改密碼"
        }
    }
    if ($sys.PasswordPolicy.LogonAuditSuccessEnabled -eq $false) {
        $pwdBlindSpots += [ordered]@{
            Area   = "Windows 登入稽核未開啟"
            Reason = "本機未開啟 Logon 成功稽核，無法透過 Event ID 4624 交叉證明過去 30 天無背景服務登入"
            HowTo  = "建議開啟稽核，並於改完密碼後執行 -PostCheck 觀察是否有 4625 登入失敗"
        }
    }
    if (-not $sys.IsElevatedAdmin) {
        $pwdBlindSpots += [ordered]@{
            Area   = "非系統管理員權限執行"
            Reason = "本次未以系統管理員身分執行，可能漏讀 IIS 設定、排程與 Security Event Log"
            HowTo  = "請改以「以系統管理員身分執行」重跑一次本工具以取得 100% 完整結果"
        }
    }

    # --- 彙整「停用帳號 / 更換管理者」必查項目 ---
    $disableNotes = @()
    if ($sys.OtherEnabledAdminCount -eq 0) {
        $disableNotes += [ordered]@{
            Level    = "阻擋停用"
            Category = "備援管理者帳號"
            Item     = "目前無其他啟用中的 Administrators 成員"
            Action   = "【停用前必做】務必先建立新管理者帳號、加入 Administrators 群組並實測本機/RDP 登入成功，絕不可直接停用 $target。"
        }
    } else {
        $otherNames = (@($sys.AdministratorsGroup | Where-Object { (-not $_.IsTarget) -and ($_.Enabled -eq $true) } | ForEach-Object { $_.Name }) -join ", ")
        $disableNotes += [ordered]@{
            Level    = "已具備（請先實測）"
            Category = "備援管理者帳號"
            Item     = "目前尚有 $($sys.OtherEnabledAdminCount) 位啟用中管理者：$otherNames"
            Action   = "停用 $target 前，請先實際使用備援或新管理者帳號登入並確認具備完整系統管理員權限。"
        }
    }

    foreach ($inst in @($sql.InstancesAudited)) {
        if (-not $inst.Connected) {
            $disableNotes += [ordered]@{
                Level    = "需人工確認"
                Category = "MSSQL 登入權限"
                Item     = "SQL 執行個體 [$($inst.InstanceName)] 目前無法以 $target 整合驗證連線"
                Action   = "顯示 SQL 應未直接依賴 $target，但停用前仍建議用 SSMS（以 sa 或現有 DBA 帳號）確認無 SQL Agent Job Owner 或 DB Owner 綁定 $target。"
            }
        } else {
            if ($inst.TargetIsSysadmin -and $inst.OtherSysadmins -eq 0) {
                $disableNotes += [ordered]@{
                    Level    = "阻擋停用"
                    Category = "MSSQL Sysadmin"
                    Item     = "[$($inst.InstanceName)] 沒有其他啟用中的 sysadmin 帳號"
                    Action   = "【停用前必做】先將新管理者帳號加入 SQL sysadmin 角色並測試登入，避免鎖死資料庫。"
                }
            }
            foreach ($j in @($inst.JobOwnersMatch)) {
                $disableNotes += [ordered]@{
                    Level    = "必改項目"
                    Category = "MSSQL Job Owner"
                    Item     = "[$($inst.InstanceName)] Job: $($j.JobName)"
                    Action   = "將此 SQL Agent Job 擁有者改為 sa 或專用服務帳號，否則停用 $target 後排程會失敗。"
                }
            }
            foreach ($d in @($inst.DbOwnersMatch)) {
                $disableNotes += [ordered]@{
                    Level    = "建議修改"
                    Category = "MSSQL DB Owner"
                    Item     = "[$($inst.InstanceName)] Database: $($d.DbName)"
                    Action   = "將資料庫擁有者改為 sa 或專用帳號。"
                }
            }
        }
    }

    foreach ($t in @($task.MatchedTasks)) {
        if (-not $t.IsSystemNoise) {
            $disableNotes += [ordered]@{
                Level    = if ($t.StoresPassword -or $t.ReferencesProfile) { "必改項目" } else { "留意確認" }
                Category = "工作排程器"
                Item     = "$($t.TaskPath)$($t.TaskName)"
                Action   = "將排程執行身分改為新管理者或專用服務帳號" + $(if ($t.ReferencesProfile) { "，並修改路徑中寫死的 C:\Users\$target\" } else { "" })
            }
        }
    }

    if ($pit.HasSshKeys -or @($pit.DesktopOrDocScripts).Count -gt 0 -or @($pit.OdbcUserDsns).Count -gt 0 -or $pit.CurrentUserCertCount -gt 0) {
        $items = @()
        if ($pit.HasSshKeys) { $items += ".ssh 金鑰" }
        if (@($pit.DesktopOrDocScripts).Count -gt 0) { $items += "桌面/文件腳本或憑證 ($(@($pit.DesktopOrDocScripts).Count) 檔)" }
        if (@($pit.OdbcUserDsns).Count -gt 0) { $items += "ODBC User DSN ($(@($pit.OdbcUserDsns).Count) 個)" }
        if ($pit.CurrentUserCertCount -gt 0) { $items += "個人憑證 ($($pit.CurrentUserCertCount) 張)" }
        $disableNotes += [ordered]@{
            Level    = "留意移轉"
            Category = "個人設定與憑證"
            Item     = "C:\Users\$target 下偵測到：$($items -join '、')"
            Action   = "停用前請將必要腳本移至共用目錄、ODBC 改建為 System DSN、個人憑證匯出移轉。"
        }
    }

    # --- 新增：深層常駐程式 / 開機啟動 / SMB 專屬共用 / WORKGROUP Remote UAC / 備援久未登入檢查 ---
    $rt = $AuditData.RuntimeAndShare
    if ($rt) {
        if (@($rt.RunningNonSystemProcesses).Count -gt 0) {
            $pNames = (@($rt.RunningNonSystemProcesses | ForEach-Object { $_['Name'] } | Select-Object -Unique) -join "、")
            $disableNotes += [ordered]@{
                Level    = "必改項目"
                Category = "桌面常駐程式"
                Item     = "目前有 $(@($rt.RunningNonSystemProcesses).Count) 個業務/第三方程式正以 $target 身分執行：$pNames"
                Action   = "此類程式多為開在 RDP 桌面背景常駐（如 ERP / 同步工具）。停用或登出 $target 前，須規劃改用新帳號登入重啟或改為 Windows 服務。"
            }
        }
        if (@($rt.StartupItems).Count -gt 0) {
            $stNames = (@($rt.StartupItems | ForEach-Object { $_['Name'] } | Select-Object -Unique) -join "、")
            $disableNotes += [ordered]@{
                Level    = "留意移轉"
                Category = "開機自動啟動"
                Item     = "偵測到 $(@($rt.StartupItems).Count) 個位於 $target 的開機啟動項：$stNames"
                Action   = "切換新管理者帳號後，若仍需自動啟動，請將捷徑或設定移轉至新帳號或 All Users Startup。"
            }
        }
        if (@($rt.SmbSharesDirectToTarget).Count -gt 0) {
            $shNames = (@($rt.SmbSharesDirectToTarget | ForEach-Object { $_['ShareName'] } | Select-Object -Unique) -join "、")
            $disableNotes += [ordered]@{
                Level    = "必改項目"
                Category = "SMB 共用權限"
                Item     = "共用資料夾 [$shNames] 直接授權給個人帳號 $target（而非群組）"
                Action   = "請改為授權給 Administrators 群組或新管理者帳號，避免停用後無法存取共用目錄。"
            }
        }
    }

    # WORKGROUP Remote UAC 警告
    $pp = $sys.PasswordPolicy
    if ((-not $sys.PartOfDomain) -and ($pp.LocalAccountTokenFilterPolicy -eq 0)) {
        $disableNotes += [ordered]@{
            Level    = "留意通知"
            Category = "WORKGROUP Remote UAC"
            Item     = "本機為工作群組模式且 LocalAccountTokenFilterPolicy = 0（預設開啟遠端 UAC 過濾）"
            Action   = "內建 Administrator (SID-500) 不受此限，但換成其他新建管理者帳號後，外部透過 \\$($sys.Hostname)\C$ 或遠端管理工具連線可能出現 Access Denied，請先行實測。"
        }
    }

    # 備援管理者健康度檢查（久未登入 / 被鎖定 / 強制下次改密）
    $backupAdmins = @($sys.AdministratorsGroup | Where-Object { -not $_.IsTarget })
    foreach ($ba in $backupAdmins) {
        if ($ba.LockedOut) {
            $disableNotes += [ordered]@{
                Level    = "阻擋停用"
                Category = "備援帳號鎖定"
                Item     = "備援管理者 $($ba.Name) 目前處於「已鎖定」狀態"
                Action   = "請先解除鎖定並實測登入成功，否則停用 $target 後將鎖死系統。"
            }
        }
        if ($ba.MustChangePwdAtNextLogon) {
            $disableNotes += [ordered]@{
                Level    = "阻擋停用"
                Category = "備援帳號 RDP NLA 地雷"
                Item     = "備援管理者 $($ba.Name) 勾選了「下次登入必須變更密碼」"
                Action   = "若本機啟用 RDP NLA，此選項會直接導致遠端桌面無法登入！停用 $target 前務必先取消或先完成本機改密並實測 RDP 登入。"
            }
        }
        if ($ba.Enabled -and ($null -ne $ba.LastLogonDaysAgo) -and ($ba.LastLogonDaysAgo -gt 90)) {
            $disableNotes += [ordered]@{
                Level    = "留意確認"
                Category = "備援帳號久未登入"
                Item     = "備援管理者 $($ba.Name) 已超過 $([math]::Floor($ba.LastLogonDaysAgo)) 天未登入（上次：$($ba.LastLogon)）"
                Action   = "停用 $target 前，請務必確認仍記得 $($ba.Name) 的密碼並實際完成一次 RDP／本機登入驗證。"
            }
        }
    }

    # 稽核原則未開啟警示
    if ($pp.LogonAuditSuccessEnabled -eq $false -or $pp.LogonAuditFailureEnabled -eq $false) {
        $disableNotes += [ordered]@{
            Level    = "留意確認"
            Category = "安全性稽核原則"
            Item     = "Logon 稽核原則現況：$($pp.LogonAuditSetting)"
            Action   = "若未完整開啟成功與失敗登入稽核，4624/4625 紀錄可能不完整，無法百分百保證無外部系統連線。建議依 ISO 27001 開啟「成功與失敗」稽核。"
        }
    }

    if (@($ev.ExternalIPs).Count -gt 0) {
        $disableNotes += [ordered]@{
            Level    = "留意通知"
            Category = "外部來源連線"
            Item     = "近 $($ev.LookbackDays) 天共有 $(@($ev.ExternalIPs).Count) 個外部 IP 以 $target 登入（$($ev.ExternalIPs -join ', ')）"
            Action   = "請確認下方登入紀錄表：若皆為 IT 工程師電腦（RDP/檔案共用），改密碼或換帳號後通知改用新帳密即可；若有監控/備份主機則須同步修改。"
        }
    }

    # --- 建立「絕對防鎖死：停用前安全通行證 (Pre-Flight Anti-Lockout Gate)」---
    $antiLockoutGate = @()

    # Gate 1: 健康備援管理者
    $g1Ok = ($sys.HealthyBackupAdminCount -gt 0)
    $antiLockoutGate += [ordered]@{
        Gate   = "1. 具備可用備援管理者"
        Status = if ($g1Ok) { "通過" } else { "阻擋" }
        Detail = if ($g1Ok) { "共有 $($sys.HealthyBackupAdminCount) 位「啟用中、未鎖定、未到期、非強制下次改密」的備援管理者。" } else { "無健康可用的備援管理者！嚴禁停用 $target，請先建立並實測新管理者帳號。" }
    }

    # Gate 2: RDP 登入權限與 Deny 清單
    $denyRdpStr = if (@($pp.DenyRdpPrincipals).Count -gt 0) { $pp.DenyRdpPrincipals -join ", " } else { "無" }
    $allowRdpStr = if (@($pp.AllowRdpPrincipals).Count -gt 0) { $pp.AllowRdpPrincipals -join ", " } else { "未讀取（預設 Administrators）" }
    $adminInDeny = (@($pp.DenyRdpPrincipals | Where-Object { $_ -match '(?i)Administrators' }).Count -gt 0)
    $rdpPortInfo = if ($null -ne $pp.RdpPort) { "Port $($pp.RdpPort) / NLA=$(if($pp.RdpNlaEnabled){'開啟'}else{'關閉'})" } else { "未知" }
    $antiLockoutGate += [ordered]@{
        Gate   = "2. RDP 遠端登入權限未被拒絕"
        Status = if ($adminInDeny) { "阻擋" } elseif ($pp.RdpEnabled -eq $false) { "警告" } else { "通過" }
        Detail = "RDP 狀態=$(if($pp.RdpEnabled){'啟用'}elseif($pp.RdpEnabled -eq $false){'停用'}else{'未知'})（$rdpPortInfo）｜允許：$allowRdpStr｜拒絕：$denyRdpStr"
    }

    # Gate 3: 無快取密碼本機服務相依
    $antiLockoutGate += [ordered]@{
        Gate   = "3. 無本機服務／IIS／排程綁定密碼"
        Status = if ($pwdActionItems.Count -eq 0) { "通過" } else { "警告" }
        Detail = if ($pwdActionItems.Count -eq 0) { "無任何本機服務、IIS 集區或已存密排程相依於 $target。" } else { "仍有 $($pwdActionItems.Count) 項相依設定，停用前須先改掛至專用服務帳號或新管理者。" }
    }

    # Gate 4: 無目標帳號桌面常駐業務程式
    $procCnt = if ($rt) { @($rt.RunningNonSystemProcesses).Count } else { 0 }
    $antiLockoutGate += [ordered]@{
        Gate   = "4. 無 $target 桌面常駐業務程式"
        Status = if ($procCnt -eq 0) { "通過" } else { "警告" }
        Detail = if ($procCnt -eq 0) { "未偵測到以 $target 執行的第三方／ERP 桌面常駐程式。" } else { "偵測到 $procCnt 個程式正在以 $target 執行，登出或停用前請先確認移轉。" }
    }

    # Gate 5: 稽核原則完整度
    $auditOk = ($pp.LogonAuditSuccessEnabled -eq $true -and $pp.LogonAuditFailureEnabled -eq $true)
    $antiLockoutGate += [ordered]@{
        Gate   = "5. 登入稽核原則 (4624/4625) 有效性"
        Status = if ($auditOk) { "通過" } else { "警告" }
        Detail = "目前狀態：$($pp.LogonAuditSetting)"
    }

    return [ordered]@{
        PasswordActionItems = $pwdActionItems
        PasswordBlindSpots  = $pwdBlindSpots
        CanChangePwdSafely  = ($pwdActionItems.Count -eq 0)
        DisableAccountNotes = $disableNotes
        HasDisableBlocker   = (@($disableNotes | Where-Object { $_.Level -in @("阻擋停用", "必改項目") }).Count -gt 0)
        AntiLockoutGate     = $antiLockoutGate
    }
}

function New-HtmlReport {
    param(
        [hashtable]$AuditData,
        $AiResult
    )
    $sys     = $AuditData.SystemInfo
    $svc     = $AuditData.Services
    $iis     = $AuditData.IIS
    $task    = $AuditData.ScheduledTasks
    $com     = $AuditData.ComPlusAndLogon
    $sql     = $AuditData.SqlServer
    $ev      = $AuditData.EventLog4624
    $pit     = $AuditData.DisableAccountPitfalls
    $rt      = $AuditData.RuntimeAndShare
    $postChk = $AuditData.PostChangeCheck
    $cfgObj  = $AuditData.ConfigScriptReferences
    $cfg     = if ($cfgObj -and $null -ne $cfgObj.Findings) { @($cfgObj.Findings) } else { @() }
    $verdict = Get-LocalVerdictSummary -AuditData $AuditData

    $hostName      = Escape-Html $sys.Hostname
    $targetAcc     = Escape-Html $sys.TargetAccount
    $scanTime      = Escape-Html $sys.ScanTime
    $pwdItems      = @($verdict.PasswordActionItems)
    $pwdBlindSpots = @($verdict.PasswordBlindSpots)
    $disNotes      = @($verdict.DisableAccountNotes)
    $gateItems     = @($verdict.AntiLockoutGate)

    # 右上角方正狀態印章（沉穩稽核風）
    $stampHtml = if ($postChk -and $postChk.Enabled) {
        if ($postChk.OverallHealthy) {
            "<div class='stamp stamp-ok'><div class='stamp-title'>變更後健康覆核</div><div class='stamp-val'>系統運作正常</div></div>"
        } else {
            "<div class='stamp stamp-warn'><div class='stamp-title'>變更後健康覆核</div><div class='stamp-val'>發現異常需處理</div></div>"
        }
    } elseif ($verdict.CanChangePwdSafely) {
        "<div class='stamp stamp-ok'><div class='stamp-title'>密碼變更評估</div><div class='stamp-val'>可直接單獨更換</div></div>"
    } else {
        "<div class='stamp stamp-warn'><div class='stamp-title'>密碼變更評估</div><div class='stamp-val'>須同步修改 $($pwdItems.Count) 項</div></div>"
    }

    # --- 變更後健康覆核區塊 (-PostCheck 啟用時顯示於最頂部) ---
    $postCheckHtml = ""
    if ($postChk -and $postChk.Enabled) {
        $pcCls = if ($postChk.OverallHealthy) { "verdict-ok" } else { "verdict-danger" }
        $pcHead = if ($postChk.OverallHealthy) {
            "【變更後健康覆核通過】所有自動啟動服務皆正常運行，近 $($postChk.LookbackHours) 小時無 4625 登入失敗"
        } else {
            "【變更後健康覆核警示】偵測到服務未啟動或出現新登入失敗，請立即檢視下方明細"
        }
        $pwdUpdText = if ($postChk.PasswordRecentlyChanged) { "是（$($postChk.PasswordAgeHours) 小時前更新）" } else { "否（距離上次改密已 $($postChk.PasswordAgeHours) 小時）" }

        $stoppedRows = ""
        if (@($postChk.StoppedAutoServices).Count -eq 0) {
            $stoppedRows = "<tr><td colspan='4' class='empty'>所有自動啟動服務（含 MSSQL / IIS）均處於 Running 狀態。</td></tr>"
        } else {
            foreach ($ss in @($postChk.StoppedAutoServices)) {
                $critTag = if ($ss.IsCritical) { "<span class='status-danger'>[核心服務]</span> " } else { "" }
                $stoppedRows += "<tr><td>$critTag<strong>$(Escape-Html $ss.DisplayName)</strong> (<code>$(Escape-Html $ss.Name)</code>)</td><td>$(Escape-Html $ss.StartName)</td><td><span class='status-danger'>$(Escape-Html $ss.State)</span></td><td>請立即確認該服務是否因密碼變更而無法啟動</td></tr>"
            }
        }

        $recentFailRows = ""
        if (@($postChk.RecentFailedLogons4625).Count -eq 0) {
            $recentFailRows = "<tr><td colspan='5' class='empty'>近 $($postChk.LookbackHours) 小時無任何 Event ID 4625 登入失敗紀錄。</td></tr>"
        } else {
            foreach ($rf in @($postChk.RecentFailedLogons4625)) {
                $recentFailRows += "<tr><td>$(Escape-Html $rf.Time)</td><td><code>$(Escape-Html $rf.SourceIP)</code></td><td>$(Escape-Html $rf.Workstation)</td><td>$(Escape-Html $rf.LogonType)</td><td><span class='status-danger'>$(Escape-Html $rf.FailureReason)</span></td></tr>"
            }
        }

        $postCheckHtml = @"
        <div class="verdict $pcCls">
          <div class="verdict-head">$pcHead</div>
          <p><strong>密碼近 $($postChk.LookbackHours) 小時是否已更新：</strong>$pwdUpdText ｜ <strong>異常停止之自動服務：</strong>$(@($postChk.StoppedAutoServices).Count) 個 ｜ <strong>近期 4625 登入失敗：</strong>$(@($postChk.RecentFailedLogons4625).Count) 筆</p>
        </div>
        <h3>變更後覆核：自動啟動服務停止清單</h3>
        <table class="data">
          <thead><tr><th>服務名稱</th><th style="width:190px">啟動帳號</th><th style="width:95px">目前狀態</th><th>建議處置</th></tr></thead>
          <tbody>$stoppedRows</tbody>
        </table>
        <h3>變更後覆核：近 $($postChk.LookbackHours) 小時登入失敗抓漏（Event ID 4625）</h3>
        <table class="data">
          <thead><tr><th style="width:155px">發生時間</th><th style="width:135px">來源 IP</th><th style="width:140px">來源主機</th><th style="width:190px">登入類型</th><th>失敗原因</th></tr></thead>
          <tbody>$recentFailRows</tbody>
        </table>
"@
    }

    # --- 頂部核心結論區（直接明確回答「能不能單獨改密碼」與「停用要注意什麼」）---
    if ($verdict.CanChangePwdSafely) {
        $pwdVerdictBox = @"
        <div class="verdict verdict-ok">
          <div class="verdict-head">一、單獨更換【$targetAcc】密碼：可直接更換，不影響現有本機服務運作</div>
          <p>經完整檢查 Windows 服務、IIS 網站與應用程式集區、MSSQL 資料庫服務、工作排程器（已儲存密碼項目）、COM+ 元件與自動登入設定，<strong>皆無任何項目綁定 $targetAcc 的快取密碼</strong>。更換密碼後<strong>無須同步修改其他本機服務</strong>；僅需注意下方「外部連線紀錄」中的 IT 管理人員或系統，下次透過 RDP／網路共享連線時改用新密碼即可。</p>
        </div>
"@
    } else {
        $pwdVerdictBox = @"
        <div class="verdict verdict-danger">
          <div class="verdict-head">一、單獨更換【$targetAcc】密碼：請勿直接更換！更換後須同步修改以下 $($pwdItems.Count) 個項目</div>
          <p>系統偵測到共有 <strong>$($pwdItems.Count) 個項目</strong>直接相依於 $targetAcc 的密碼或設定參照。若只單獨變更帳號密碼，將導致相關站台、排程或服務在當下或主機重啟後中斷。請務必依下方「第 1 節：更換密碼必改清單」逐一同步更新。</p>
        </div>
"@
    }

    $disBoxClass = if ($verdict.HasDisableBlocker) { "verdict-danger" } else { "verdict-warn" }
    $disHeadText = if ($sys.HealthyBackupAdminCount -eq 0) {
        "二、停用【$targetAcc】並更換新管理者：禁止停用！（尚無健康可用的備援管理者帳號，停用將導致系統鎖死）"
    } elseif ($verdict.HasDisableBlocker) {
        "二、停用【$targetAcc】並更換新管理者：停用前須先完成移轉或解除阻擋項目"
    } else {
        "二、停用【$targetAcc】並更換新管理者：已具備 $($sys.HealthyBackupAdminCount) 位健康備援管理者，停用前請核對下方防鎖死通行證"
    }
    $disVerdictBox = @"
    <div class="verdict $disBoxClass">
      <div class="verdict-head">$disHeadText</div>
      <p>相較於單純換密碼，停用帳號還須核對「備援帳號健康度與 RDP 權限（防鎖死）」、「桌面常駐業務程式」、「SQL 權限與擁有者」、「SMB 共用權限」及「WORKGROUP Remote UAC」，請依第 2 節逐項確認。</p>
    </div>
"@

    # --- 第 1 節：更換密碼影響總表（三層透明架構：必改項目 / 掃描盲區人工確認 / 已詳細掃描且安全證明）---
    $svcSqlSummary = if (@($svc.AllSqlServices).Count -gt 0) {
        $acctList = (@($svc.AllSqlServices | ForEach-Object { $_['StartName'] } | Select-Object -Unique) -join "、")
        "已掃描全機 $(@($svc.AllSqlServices).Count) 個 SQL 服務，啟動帳號皆為 $acctList"
    } else { "本機未安裝 MSSQL 服務" }
    $sqlMatchedCount = @($svc.MatchedServices | Where-Object { $_.IsSqlServer }).Count
    $nonSqlSvcCount  = @($svc.MatchedServices | Where-Object { -not $_.IsSqlServer }).Count

    $iisMatchedCount = @($iis.AppPoolsUsingTarget).Count + @($iis.VirtualDirsUsingTarget).Count + @($iis.AnonAuthUsingTarget).Count + @($iis.SharedConfigUsingTarget).Count
    $iisDetail = if (-not $iis.IisInstalled) {
        "本機未安裝 IIS"
    } elseif ($iisMatchedCount -eq 0) {
        "已掃描 $($iis.TotalAppPoolsScanned) 個應用程式集區（全域預設=$($iis.DefaultPoolIdentity)）與 $($iis.TotalSitesScanned) 個站台，均未綁定 $targetAcc"
    } else { "偵測到 $iisMatchedCount 項 IIS 設定綁定 $targetAcc" }

    $realPwdTasks  = @($task.MatchedTasks | Where-Object { $_.StoresPassword -and (-not $_.IsSystemNoise) })
    $noiseTasks    = @($task.MatchedTasks | Where-Object { $_.IsSystemNoise -or (-not $_.StoresPassword) })
    $taskDetail = if ($realPwdTasks.Count -gt 0) {
        "已掃描 $($task.TotalTasksScanned) 個排程，發現 $($realPwdTasks.Count) 個存有密碼需同步更新"
    } elseif ($noiseTasks.Count -gt 0) {
        $nNames = ($noiseTasks | ForEach-Object { "$($_.TaskName) [LogonType=$($_.LogonType)]" }) -join "；"
        "已掃描 $($task.TotalTasksScanned) 個排程，僅有 $($noiseTasks.Count) 個不存密／內建互動排程：$nNames（不影響改密碼）"
    } else { "已掃描 $($task.TotalTasksScanned) 個排程，均無儲存 $targetAcc 密碼" }

    $mappedMatchCnt = @($com.PersistentNetDrives | Where-Object { $_.UsesTarget }).Count
    $odbcMatchCnt   = @($com.OdbcSystemMatches).Count
    $comCount = @($com.ComPlusApps).Count + $(if ($com.AutoAdminLogon -and $com.AutoAdminLogon.AutoAdminLogon -eq "1" -and $com.AutoAdminLogon.UsesTarget) { 1 } else { 0 }) + @($com.CredentialManager).Count + $mappedMatchCnt
    $comDetail = if ($comCount -eq 0 -and $odbcMatchCnt -eq 0) { "已逐一檢查 COM+、Winlogon 自動登入、認證管理員、永久網路磁碟機與 ODBC System DSN，均未綁定 $targetAcc" } else { "偵測到 $comCount 項必改設定、$odbcMatchCnt 項 ODBC 需確認" }

    $sqlCredCount = 0
    foreach ($inst in @($sql.InstancesAudited)) { $sqlCredCount += @($inst.CredentialsMatch).Count }

    $scannedDirCnt = if ($cfgObj) { @($cfgObj.ScannedDirs).Count } else { 0 }
    $scannedFileCnt = if ($cfgObj) { $cfgObj.TotalFilesScanned } else { 0 }
    $bgLogonCnt = if ($null -ne $ev.BackgroundAutoLogonCount) { $ev.BackgroundAutoLogonCount } else { 0 }
    $bgProofDetail = if ($sys.PasswordPolicy.LogonAuditSuccessEnabled -eq $true) {
        "已查核近 $($ev.LookbackDays) 天共 $($ev.TotalEvents) 筆 4624 登入紀錄：系統背景服務／批次排程／明文驗證（LogonType 4/5/8）共 $bgLogonCnt 筆"
    } else {
        "因登入稽核原則未完整開啟或無權限讀取，無法提供 4624 背景登入實證"
    }

    $checkMatrix = @(
        [ordered]@{ Cat="Windows 服務（全機掃描）"; Affected=($nonSqlSvcCount -gt 0); Status=$(if($nonSqlSvcCount -gt 0){"必須同步修改 ($nonSqlSvcCount 項)"}else{"不受影響（無須修改）"}); Detail=$(if($nonSqlSvcCount -gt 0){"已掃描全機 $($svc.TotalServicesScanned) 個服務，發現 $nonSqlSvcCount 個以 $targetAcc 啟動"}else{"已掃描全機 $($svc.TotalServicesScanned) 個服務，0 個非 SQL 服務以 $targetAcc 啟動"}) },
        [ordered]@{ Cat="MSSQL 資料庫服務與認證"; Affected=(($sqlMatchedCount + $sqlCredCount) -gt 0); Status=$(if(($sqlMatchedCount + $sqlCredCount) -gt 0){"必須同步修改"}else{"不受影響（無須修改）"}); Detail=$svcSqlSummary },
        [ordered]@{ Cat="IIS 站台、集區與共用組態"; Affected=($iisMatchedCount -gt 0); Status=$(if($iisMatchedCount -gt 0){"必須同步修改 ($iisMatchedCount 項)"}else{"不受影響（無須修改）"}); Detail=$iisDetail },
        [ordered]@{ Cat="工作排程器 (Task Scheduler)"; Affected=($realPwdTasks.Count -gt 0); Status=$(if($realPwdTasks.Count -gt 0){"必須同步修改 ($($realPwdTasks.Count) 項)"}else{"不受影響（無須修改）"}); Detail=$taskDetail },
        [ordered]@{ Cat="COM+ / 自動登入 / 磁碟機 / ODBC"; Affected=($comCount -gt 0); Status=$(if($comCount -gt 0){"必須同步修改 ($comCount 項)"}else{"不受影響（無須修改）"}); Detail=$comDetail },
        [ordered]@{ Cat="近 $($ev.LookbackDays) 天背景自動登入實證"; Affected=($bgLogonCnt -gt 0); Status=$(if($bgLogonCnt -gt 0){"偵測到背景登入 ($bgLogonCnt 筆)"}elseif($sys.PasswordPolicy.LogonAuditSuccessEnabled -eq $true){"已實證無背景使用"}else{"稽核未開無法實證"}); Detail=$bgProofDetail },
        [ordered]@{ Cat="設定檔、腳本與 Impersonate"; Affected=($cfg.Count -gt 0); Status=$(if($cfg.Count -gt 0){"需人工複核 ($($cfg.Count) 處)"}else{"未發現硬編碼"}); Detail="已自動掃描 $scannedDirCnt 個目錄、共 $scannedFileCnt 個設定檔與腳本，命中 $($cfg.Count) 處" }
    )

    $matrixRowsHtml = ""
    foreach ($m in $checkMatrix) {
        $stClass = if ($m.Affected) { "status-danger" } elseif ($m.Status -match "無法實證") { "status-warn" } else { "status-ok" }
        $matrixRowsHtml += "<tr><td><strong>$(Escape-Html $m.Cat)</strong></td><td><span class='$stClass'>$(Escape-Html $m.Status)</span></td><td>$(Escape-Html $m.Detail)</td></tr>"
    }

    # 1-A. 確定必須同步修改項目表 (即使為 0 項也明確呈現，徹底消除疑惑)
    $pwdActionRows = ""
    if ($pwdItems.Count -eq 0) {
        $pwdActionRows = "<tr><td colspan='4' class='empty'><span class='status-ok'>0 項 — 本機自動掃描未發現任何更換【$targetAcc】密碼後必須同步修改的服務、IIS、排程或元件。</span></td></tr>"
    } else {
        foreach ($pi in $pwdItems) {
            $pwdActionRows += "<tr><td><strong>$(Escape-Html $pi.Category)</strong></td><td><code>$(Escape-Html $pi.Item)</code><div class='subtext'>$(Escape-Html $pi.Detail)</div></td><td>$(Escape-Html $pi.Timing)</td><td>$(Escape-Html $pi.Action)</td></tr>"
        }
    }
    $pwdActionTableHtml = @"
    <h3>1-A. 確定必須同步修改清單（共 $($pwdItems.Count) 項 — 未改將導致中斷）</h3>
    <table class="data">
      <thead><tr><th style="width:155px">類別</th><th style="width:280px">影響項目與現況</th><th style="width:190px">未改時之中斷時機</th><th>修改方式</th></tr></thead>
      <tbody>$pwdActionRows</tbody>
    </table>
"@

    # 1-B. 掃描盲區與需人工 1 分鐘複核清單 (老實列出工具無法自動穿透的地方，讓人完全有底！)
    $blindRows = ""
    if ($pwdBlindSpots.Count -eq 0) {
        $blindRows = "<tr><td colspan='3' class='empty'><span class='status-ok'>0 項 — 本次無掃描盲區或需額外人工複核之項目。</span></td></tr>"
    } else {
        foreach ($bs in $pwdBlindSpots) {
            $blindRows += "<tr><td><strong class='status-warn'>$(Escape-Html $bs.Area)</strong></td><td>$(Escape-Html $bs.Reason)</td><td>$(Escape-Html $bs.HowTo)</td></tr>"
        }
    }
    $blindSpotTableHtml = @"
    <h3>1-B. 掃描盲區與人工 1 分鐘確認清單（共 $($pwdBlindSpots.Count) 項 — 確保完全零遺漏）</h3>
    <table class="data">
      <thead><tr><th style="width:220px">需人工確認範圍</th><th style="width:330px">為什麼需要人工看一眼</th><th>1 分鐘快速確認方式</th></tr></thead>
      <tbody>$blindRows</tbody>
    </table>
"@

    # 關鍵服務啟動帳號實查清冊 (讓管理員親眼確認每支重要 SQL / Web / 第三方服務到底用哪個帳號跑)
    $keySvcHtml = ""
    if (@($svc.KeyAppServices).Count -gt 0) {
        $ksRows = ""
        foreach ($ks in @($svc.KeyAppServices)) {
            $ksCls = if ($ks.UsesTarget) { "status-danger" } else { "status-ok" }
            $ksRows += "<tr><td>$(Escape-Html $ks.Category)</td><td><strong>$(Escape-Html $ks.DisplayName)</strong> <span class='subtext'>($(Escape-Html $ks.Name))</span></td><td><code class='$ksCls'>$(Escape-Html $ks.StartName)</code></td><td>$(Escape-Html $ks.StartMode) / $(Escape-Html $ks.State)</td></tr>"
        }
        $keySvcHtml = @"
        <details style="margin-top:8px; margin-bottom:14px">
          <summary>展開查看：本機關鍵服務（MSSQL / IIS / 第三方業務與備份服務，共 $(@($svc.KeyAppServices).Count) 項）啟動帳號實查清冊</summary>
          <table class="data" style="margin-top:10px; margin-bottom:4px">
            <thead><tr><th style="width:120px">類別</th><th>服務名稱</th><th style="width:230px">實際啟動帳號</th><th style="width:130px">啟動 / 狀態</th></tr></thead>
            <tbody>$ksRows</tbody>
          </table>
        </details>
"@
    }

    # 已自動掃描之程式／設定檔目錄清冊
    $scannedDirsHtml = ""
    if ($cfgObj -and @($cfgObj.ScannedDirs).Count -gt 0) {
        $dirList = (@($cfgObj.ScannedDirs) | ForEach-Object { "<code>$(Escape-Html $_)</code>" }) -join "、 "
        $scannedDirsHtml = "<div class='subtext' style='margin-bottom:12px'><strong>本次已自動掃描之設定檔與腳本目錄（共 $($cfgObj.TotalFilesScanned) 檔）：</strong>$dirList（若另有其他業務程式目錄如 D:\Apps，執行時可加 <code>-ScanPaths @('D:\Apps')</code> 一併納入）</div>"
    }

    $iisOverviewHtml = ""
    if ($iis.IisInstalled -and @($iis.SitesOverview).Count -gt 0) {
        $sRows = ""
        foreach ($so in @($iis.SitesOverview)) {
            $sRows += "<tr><td><strong>$(Escape-Html $so.SiteName)</strong></td><td><code>$(Escape-Html $so.Bindings)</code></td><td>$(Escape-Html $so.AppPool)</td><td><code>$(Escape-Html $so.PoolIdentity)</code></td><td><code>$(Escape-Html $so.PhysicalPath)</code></td></tr>"
        }
        $iisOverviewHtml = @"
        <h3>IIS 站台與應用程式集區清冊（確認實際執行身分）</h3>
        <table class="data">
          <thead><tr><th style="width:160px">站台名稱</th><th style="width:180px">繫結資訊</th><th style="width:140px">應用程式集區</th><th style="width:170px">集區執行身分</th><th>實體路徑</th></tr></thead>
          <tbody>$sRows</tbody>
        </table>
"@
    }

    # 1-D. 全機其他自訂帳號相依提醒 (非系統虛擬帳戶，如 .\104 啟動 SQL)
    $otherCust = $AuditData.OtherCustomAccounts
    $otherCustDeps = if ($otherCust -and $null -ne $otherCust.Dependencies) { @($otherCust.Dependencies) } else { @() }
    $otherCustRows = ""
    if ($otherCustDeps.Count -eq 0) {
        $otherCustRows = "<tr><td colspan='5' class='empty'><span class='status-ok'>0 項 — 全機無其他本機／網域自訂帳號綁定服務、IIS 集區、排程或 COM+（其餘服務皆使用 Windows 內建系統／虛擬帳戶）。</span></td></tr>"
    } else {
        foreach ($oc in $otherCustDeps) {
            $otherCustRows += "<tr><td><strong class='status-warn'><code>$(Escape-Html $oc['Account'])</code></strong></td><td><strong>$(Escape-Html $oc['Category'])</strong></td><td>$(Escape-Html $oc['ItemName'])</td><td>$(Escape-Html $oc['Status'])</td><td>$(Escape-Html $oc['Note'])</td></tr>"
        }
    }
    $otherCustomHtml = @"
    <h3>1-D. 全機其他自訂帳號相依提醒（非系統虛擬帳戶，共 $($otherCustDeps.Count) 項）</h3>
    <div class="subtext" style="margin-bottom:6px">以下項目<strong>不是</strong>使用本次目標帳號【$targetAcc】（故更改 $targetAcc 密碼<strong>不會</strong>影響它們），但使用了其他自訂帳號。日後若要變更這些帳號密碼或將其停用，請務必同步更新下列服務：</div>
    <table class="data">
      <thead><tr><th style="width:150px">綁定之自訂帳號</th><th style="width:130px">類別</th><th style="width:230px">影響項目名稱</th><th style="width:135px">目前狀態</th><th>日後改密注意事項</th></tr></thead>
      <tbody>$otherCustRows</tbody>
    </table>
"@

    # --- 第 2 節：絕對防鎖死安全通行檢核表 + 停用檢核明細 + 桌面常駐/工作階段 + 4624/4625 ---
    $gateRowsHtml = ""
    foreach ($g in $gateItems) {
        $gCls = switch ($g.Status) { "阻擋" { "status-danger" } "警告" { "status-warn" } default { "status-ok" } }
        $gateRowsHtml += "<tr><td><strong>$(Escape-Html $g.Gate)</strong></td><td><span class='$gCls'>$(Escape-Html $g.Status)</span></td><td>$(Escape-Html $g.Detail)</td></tr>"
    }

    $disRowsHtml = ""
    foreach ($dn in $disNotes) {
        $cls = switch ($dn.Level) {
            "阻擋停用" { "status-danger" }
            "必改項目" { "status-danger" }
            "需人工確認" { "status-warn" }
            "留意移轉" { "status-warn" }
            "留意通知" { "status-warn" }
            "留意確認" { "status-warn" }
            default { "status-ok" }
        }
        $disRowsHtml += "<tr><td><span class='$cls'>$(Escape-Html $dn.Level)</span></td><td><strong>$(Escape-Html $dn.Category)</strong></td><td>$(Escape-Html $dn.Item)</td><td>$(Escape-Html $dn.Action)</td></tr>"
    }

    # 桌面常駐程式與使用中 RDP Session 區塊
    $runtimeHtml = ""
    if ($rt) {
        $procRows = ""
        if (@($rt.RunningNonSystemProcesses).Count -eq 0) {
            $procRows = "<tr><td colspan='4' class='empty'>目前未偵測到以 $targetAcc 執行的第三方／業務桌面常駐程式。</td></tr>"
        } else {
            foreach ($rp in @($rt.RunningNonSystemProcesses)) {
                $procRows += "<tr><td><strong>$(Escape-Html $rp.Name)</strong></td><td>$($rp.ProcessId)</td><td><code>$(Escape-Html $rp.Path)</code></td><td><code>$(Escape-Html $rp.CommandLine)</code></td></tr>"
            }
        }
        $sessSummary = if (@($rt.ActiveRdpSessions).Count -gt 0) {
            (@($rt.ActiveRdpSessions | ForEach-Object { "$($_.UserName) [$($_.SessionName) / $($_.State)]" }) -join "、")
        } else { "無作用中或中斷連線之使用者工作階段" }

        $runtimeHtml = @"
        <h3>目前以【$targetAcc】執行中之非系統常駐程式與作用中工作階段</h3>
        <div class="subtext" style="margin-bottom:6px">目前主機工作階段 (qwinsta)：<strong>$(Escape-Html $sessSummary)</strong></div>
        <table class="data">
          <thead><tr><th style="width:170px">程式名稱</th><th style="width:75px">PID</th><th style="width:260px">執行檔路徑</th><th>命令列（已脫敏）</th></tr></thead>
          <tbody>$procRows</tbody>
        </table>
"@
    }

    # 外部來源 IP 登入表 (Event ID 4624)
    $evRowsHtml = ""
    if (@($ev.GroupedLogons).Count -eq 0) {
        $evNote = if ([string]::IsNullOrWhiteSpace($ev.Note)) { "過去 $($ev.LookbackDays) 天無 Event ID 4624 登入紀錄。" } else { $ev.Note }
        $evRowsHtml = "<tr><td colspan='5' class='empty'>$(Escape-Html $evNote)</td></tr>"
    } else {
        foreach ($lg in @($ev.GroupedLogons)) {
            $evRowsHtml += "<tr><td><code>$(Escape-Html $lg.SourceIP)</code></td><td>$(Escape-Html $lg.WorkstationName)</td><td>$(Escape-Html $lg.LogonType)</td><td>$($lg.Count) 次</td><td>$(Escape-Html $lg.LastSeen)</td></tr>"
        }
    }

    # 登入失敗表 (Event ID 4625)
    $evFailRowsHtml = ""
    if (@($ev.GroupedFailedLogons).Count -eq 0) {
        $fNote = if ([string]::IsNullOrWhiteSpace($ev.FailedNote)) { "過去 $($ev.LookbackDays) 天無 Event ID 4625 登入失敗紀錄。" } else { $ev.FailedNote }
        $evFailRowsHtml = "<tr><td colspan='5' class='empty'>$(Escape-Html $fNote)</td></tr>"
    } else {
        foreach ($fl in @($ev.GroupedFailedLogons)) {
            $evFailRowsHtml += "<tr><td><code>$(Escape-Html $fl.SourceIP)</code></td><td>$(Escape-Html $fl.WorkstationName)</td><td>$(Escape-Html $fl.LogonType)</td><td><span class='status-danger'>$(Escape-Html $fl.FailureReason)</span></td><td>$($fl.Count) 次（最後：$(Escape-Html $fl.LastSeen)）</td></tr>"
        }
    }

    # --- 第 3 節：管理者帳號現況、CIS 衛生與密碼原則基準 ---
    $adminRowsHtml = ""
    foreach ($am in @($sys.AdministratorsGroup)) {
        $stParts = @()
        if ($am.Enabled -eq $true) { $stParts += "<span class='status-ok'>啟用中</span>" } else { $stParts += "<span class='status-muted'>已停用</span>" }
        if ($am.LockedOut) { $stParts += "<div class='status-danger'>已鎖定</div>" }
        if ($am.MustChangePwdAtNextLogon) { $stParts += "<div class='status-danger'>下次登入須改密</div>" }
        if ($am.IsAccountExpired) { $stParts += "<div class='status-danger'>帳號已到期</div>" }
        $stText = ($stParts -join "")

        $ageStr = if ($null -ne $am.PasswordAgeDays) {
            $ageCls = if ($am.PasswordAgeDays -gt 90) { "status-danger" } elseif ($am.PasswordAgeDays -gt 60) { "status-warn" } else { "status-ok" }
            "<span class='$ageCls'>$($am.PasswordAgeDays) 天前</span>"
        } else { "-" }
        $neverExpStr = if ($am.PasswordNeverExpires -eq $true) { "<span class='status-danger'>是（建議關閉）</span>" } elseif ($am.PasswordNeverExpires -eq $false) { "否" } else { "-" }
        $lastLogonExtra = if (($null -ne $am.LastLogonDaysAgo) -and ($am.LastLogonDaysAgo -gt 90)) { "<div class='status-warn'>超過 $([math]::Floor($am.LastLogonDaysAgo)) 天未登入</div>" } else { "" }
        $tags = @()
        if ($am.IsTarget) { $tags += "本次目標" }
        if ($am.IsBuiltInAdmin) { $tags += "內建 SID-500" }
        $tagNote = if ($tags.Count -gt 0) { "<div class='subtext'>$($tags -join ' / ')</div>" } else { "" }
        $adminRowsHtml += "<tr><td><strong>$(Escape-Html $am.Name)</strong>$tagNote</td><td>$(Escape-Html $am.PrincipalSource)</td><td>$stText</td><td>$(Escape-Html $am.PasswordLastSet)</td><td>$ageStr</td><td>$neverExpStr</td><td>$(Escape-Html $am.LastLogon)$lastLogonExtra</td></tr>"
    }

    $pp = $sys.PasswordPolicy
    $fmtVal = { param($v, $suffix) if ($null -eq $v) { "未讀取" } else { "$v$suffix" } }
    $builtInRenamed = ($sys.BuiltInAdminDetail -and ($sys.BuiltInAdminDetail.Name -ine "Administrator"))
    $emptyPwdStr = if (@($sys.EmptyPasswordAllowedUsers).Count -eq 0) { "無" } else { $sys.EmptyPasswordAllowedUsers -join ", " }

    $polChecks = @(
        [ordered]@{ Name="密碼最短長度"; Val=(& $fmtVal $pp.MinimumPasswordLength ' 碼'); Ref="建議 >= 8~12 碼"; Ok=($null -ne $pp.MinimumPasswordLength -and $pp.MinimumPasswordLength -ge 8) },
        [ordered]@{ Name="密碼複雜度要求"; Val=$(if($null -eq $pp.PasswordComplexity){"未讀取"}elseif($pp.PasswordComplexity){"已啟用"}else{"未啟用"}); Ref="建議啟用"; Ok=($pp.PasswordComplexity -eq $true) },
        [ordered]@{ Name="密碼最長使用期限"; Val=$(if($null -eq $pp.MaximumPasswordAgeDays){"未讀取"}elseif($pp.MaximumPasswordAgeDays -le 0){"無限制"}else{"$($pp.MaximumPasswordAgeDays) 天"}); Ref="ISO 27001 常見 <= 90 天"; Ok=($null -ne $pp.MaximumPasswordAgeDays -and $pp.MaximumPasswordAgeDays -gt 0 -and $pp.MaximumPasswordAgeDays -le 90) },
        [ordered]@{ Name="密碼歷程記錄"; Val=(& $fmtVal $pp.PasswordHistoryCount ' 次'); Ref="建議 >= 3~5 次避免重複舊密碼"; Ok=($null -ne $pp.PasswordHistoryCount -and $pp.PasswordHistoryCount -ge 3) },
        [ordered]@{ Name="帳戶鎖定閾值"; Val=$(if($null -eq $pp.LockoutThreshold){"未讀取"}elseif($pp.LockoutThreshold -eq 0){"未啟用 (0)"}else{"錯誤 $($pp.LockoutThreshold) 次鎖定"}); Ref="建議 5 次（避免過鬆或未設）"; Ok=($null -ne $pp.LockoutThreshold -and $pp.LockoutThreshold -gt 0 -and $pp.LockoutThreshold -le 5) },
        [ordered]@{ Name="鎖定期間 / 觀察重設"; Val="$(& $fmtVal $pp.LockoutDurationMin ' 分') / $(& $fmtVal $pp.LockoutResetMin ' 分')"; Ref="建議 >= 15 分鐘"; Ok=($null -ne $pp.LockoutDurationMin -and $pp.LockoutDurationMin -ge 15) },
        [ordered]@{ Name="內建 Guest 帳號狀態"; Val=$(if($sys.GuestAccountEnabled){"啟用中（高風險）"}else{"已停用"}); Ref="CIS / ISO 27001 必須停用"; Ok=(-not $sys.GuestAccountEnabled) },
        [ordered]@{ Name="允許空密碼之啟用帳號"; Val=$emptyPwdStr; Ref="應為「無」"; Ok=(@($sys.EmptyPasswordAllowedUsers).Count -eq 0) },
        [ordered]@{ Name="內建 Administrator 更名/停用"; Val=$(if($sys.BuiltInAdminDetail){"名稱：$($sys.BuiltInAdminDetail.Name) / 啟用：$($sys.BuiltInAdminDetail.Enabled)"}else{"未知"}); Ref="建議停用或更名並改用專屬管理者帳號"; Ok=($builtInRenamed -or ($sys.BuiltInAdminDetail -and (-not $sys.BuiltInAdminDetail.Enabled))) },
        [ordered]@{ Name="登入事件稽核 (Logon Audit)"; Val=$pp.LogonAuditSetting; Ref="建議開啟「成功與失敗」確保 4624/4625 完整"; Ok=($pp.LogonAuditSuccessEnabled -eq $true -and $pp.LogonAuditFailureEnabled -eq $true) }
    )
    $polRowsHtml = ""
    foreach ($pc in $polChecks) {
        $pCls = if ($pc.Ok) { "status-ok" } else { "status-warn" }
        $pTag = if ($pc.Ok) { "符合基準" } else { "建議檢視調整" }
        $polRowsHtml += "<tr><td><strong>$(Escape-Html $pc.Name)</strong></td><td><code>$(Escape-Html $pc.Val)</code></td><td><span class='$pCls'>$pTag</span></td><td class='subtext'>$(Escape-Html $pc.Ref)</td></tr>"
    }

    # --- 第 4 節：建議變更作業步驟 (SOP) + 選用進階判讀 ---
    $sopList = @()
    if ($null -ne $AiResult -and @($AiResult.step_by_step_sop).Count -gt 0) {
        $sopList = @($AiResult.step_by_step_sop)
    } else {
        if ($verdict.CanChangePwdSafely) {
            $sopList += "確認無線上緊急作業後，直接變更 $targetAcc 密碼（建議同時取消勾選「密碼永不過期」）。"
            $sopList += "變更完成後，立即以新密碼測試本機或 RDP 遠端桌面登入，並通知近 $($ev.LookbackDays) 天曾連線的 IT 人員更新憑證。"
            $sopList += "若欲停用 $targetAcc：務必先確認「第 2 節防鎖死通行證」全部通過，並實際使用新管理者帳號完成 RDP 登入與資料庫管理測試後，再執行停用。"
            $sopList += "變更完成（或重啟驗證後）建議執行本工具加上 -PostCheck 參數，驗證所有自動啟動服務正常且無新增 4625 登入失敗。"
        } else {
            $sopList += "先排定維護時段並完成 VM 快照／備份。"
            $sopList += "變更 $targetAcc 密碼後，依第 1 節「需同步修改項目明細」逐一更新相關服務、IIS 集區、排程或設定檔密碼。"
            $sopList += "逐一重啟受影響服務／回收 IIS 集區，並執行本工具 -PostCheck 確認所有服務皆為 Running 且無 4625 登入失敗。"
            $sopList += "列印本報告（含下方 ISO 27001 變更簽核欄）留存為正式變更管理佐證。"
        }
    }
    $sopLiHtml = ($sopList | ForEach-Object { "<li>$(Escape-Html $_)</li>" }) -join ""

    $extraNotesHtml = ""
    if ($null -ne $AiResult) {
        $isoLi = (@($AiResult.iso27001_long_term_advice) | ForEach-Object { "<li>$(Escape-Html $_)</li>" }) -join ""
        $extraNotesHtml = @"
        <div class="note-box">
          <div class="note-title">進階風險判讀補充說明</div>
          <p>$(Escape-Html $AiResult.executive_summary)</p>
          $(if ($isoLi) { "<ul style='margin:8px 0 0 18px'>$isoLi</ul>" } else { "" })
        </div>
"@
    }

    $rawPrettyJson = Escape-Html ($AuditData | ConvertTo-Json -Depth 8)

    return @"
<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>帳號變更衝擊評估報告 - $hostName ($targetAcc)</title>
<style>
  * { box-sizing:border-box; }
  body { font-family: "Microsoft JhengHei", "Segoe UI", Arial, sans-serif; background:#f2f4f7; color:#1f2937; margin:0; padding:24px 16px; font-size:14px; line-height:1.55; }
  .sheet { max-width:1080px; margin:0 auto; background:#ffffff; border:1px solid #d0d7de; padding:32px 36px; }
  .doc-header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:2px solid #1f2937; padding-bottom:16px; margin-bottom:20px; flex-wrap:wrap; }
  .doc-header h1 { margin:0 0 4px 0; font-size:21px; font-weight:700; color:#111827; letter-spacing:0.3px; }
  .doc-sub { font-size:13px; color:#4b5563; }
  .stamp { border:2px solid #374151; padding:8px 14px; text-align:center; min-width:168px; }
  .stamp-title { font-size:11px; color:#4b5563; letter-spacing:0.5px; }
  .stamp-val { font-size:15px; font-weight:700; margin-top:2px; }
  .stamp-ok { border-color:#166534; color:#166534; background:#f7fcf9; }
  .stamp-warn { border-color:#991b1b; color:#991b1b; background:#fef8f8; }
  .meta-table { width:100%; border-collapse:collapse; margin-bottom:20px; font-size:13px; }
  .meta-table td { border:1px solid #d8dee4; padding:7px 10px; }
  .meta-table td.k { background:#f6f8fa; color:#374151; font-weight:600; width:15%; white-space:nowrap; }
  .meta-table td.v { width:35%; color:#111827; }
  .verdict { border:1px solid #d0d7de; border-left:5px solid #374151; padding:12px 16px; margin-bottom:12px; background:#fafbfc; }
  .verdict-ok { border-left-color:#166534; background:#f7fcf9; }
  .verdict-warn { border-left-color:#b45309; background:#fffdf5; }
  .verdict-danger { border-left-color:#b91c1c; background:#fef8f8; }
  .verdict-head { font-weight:700; font-size:15px; color:#111827; margin-bottom:4px; }
  .verdict p { margin:0; color:#374151; }
  h2 { font-size:16px; font-weight:700; color:#111827; margin:26px 0 10px; padding-bottom:6px; border-bottom:1px solid #d0d7de; }
  h3 { font-size:14px; font-weight:700; color:#1f2937; margin:16px 0 8px; }
  table.data { width:100%; border-collapse:collapse; margin-bottom:14px; font-size:13.5px; }
  table.data th, table.data td { border:1px solid #d8dee4; padding:8px 10px; text-align:left; vertical-align:top; }
  table.data th { background:#f6f8fa; font-weight:600; color:#1f2937; }
  .status-ok { color:#166534; font-weight:700; }
  .status-warn { color:#92400e; font-weight:700; }
  .status-danger { color:#991b1b; font-weight:700; }
  .status-muted { color:#6b7280; }
  .subtext { font-size:12px; color:#6b7280; margin-top:2px; }
  .empty { text-align:center; color:#6b7280; padding:14px; }
  code { font-family:Consolas, "Courier New", monospace; font-size:12.5px; background:#f3f4f6; padding:1px 5px; border:1px solid #e5e7eb; word-break:break-all; }
  ol.sop { margin:6px 0 14px 20px; padding:0; }
  ol.sop li { margin-bottom:6px; }
  .note-box { border:1px solid #d0d7de; background:#f8fafc; padding:12px 16px; margin-top:14px; }
  .note-title { font-weight:700; margin-bottom:4px; color:#111827; }
  table.signoff { width:100%; border-collapse:collapse; margin-top:10px; font-size:13px; }
  table.signoff td { border:1px solid #9ca3af; padding:10px 12px; }
  table.signoff td.sk { background:#f6f8fa; font-weight:600; width:16%; white-space:nowrap; }
  details { border:1px solid #d0d7de; padding:10px 14px; margin-top:22px; background:#fafbfc; }
  summary { cursor:pointer; font-weight:600; color:#374151; font-size:13px; }
  .json-toolbar { display:flex; justify-content:space-between; align-items:center; gap:10px; margin-top:10px; flex-wrap:wrap; }
  .btn-copy { background:#1f2937; color:#ffffff; border:1px solid #1f2937; padding:5px 12px; font-size:12.5px; font-weight:600; cursor:pointer; font-family:inherit; }
  .btn-copy:hover { background:#374151; }
  .btn-copy.copied { background:#166534; border-color:#166534; }
  pre { background:#111827; color:#e5e7eb; padding:14px; overflow-x:auto; font-size:12px; max-height:460px; margin-top:8px; }
  .footer { margin-top:24px; padding-top:10px; border-top:1px solid #e5e7eb; font-size:12px; color:#6b7280; display:flex; justify-content:space-between; }
  @media print { body { background:#fff; padding:0; } .sheet { border:none; padding:0; max-width:none; } details, .no-print { display:none; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="doc-header">
    <div>
      <h1>Windows Server 帳號變更衝擊評估報告</h1>
      <div class="doc-sub">ISO 27001 密碼定期更換與特權帳號異動前置檢核表（純唯讀盤點）</div>
    </div>
    $stampHtml
  </div>

  <table class="meta-table">
    <tr>
      <td class="k">主機名稱</td><td class="v"><strong>$hostName</strong>（$(Escape-Html $sys.Domain)）</td>
      <td class="k">盤點目標帳號</td><td class="v"><strong>$targetAcc</strong></td>
    </tr>
    <tr>
      <td class="k">作業系統</td><td class="v">$(Escape-Html $sys.OSCaption)</td>
      <td class="k">掃描時間</td><td class="v">$scanTime</td>
    </tr>
    <tr>
      <td class="k">管理者人數</td><td class="v">共 $($sys.AdminTotalCount) 位（啟用 $($sys.AdminEnabledCount) 位 / 健康備援 $($sys.HealthyBackupAdminCount) 位）</td>
      <td class="k">RDP / 上次開機</td><td class="v">Port $(if($null -ne $pp.RdpPort){$pp.RdpPort}else{'-'})（NLA=$(if($pp.RdpNlaEnabled){'開'}else{'關'})）｜ $(Escape-Html $sys.LastBootUpTime)</td>
    </tr>
  </table>

  $postCheckHtml
  $pwdVerdictBox
  $disVerdictBox

  <h2>1. 更換【$targetAcc】密碼：三層透明檢核結果（確保零遺漏）</h2>
  $pwdActionTableHtml
  $blindSpotTableHtml
  <h3>1-C. 全機自動掃描覆蓋範圍與安全確認總表</h3>
  <table class="data">
    <thead><tr><th style="width:225px">檢查類別</th><th style="width:175px">評估結論</th><th>掃描數量與實際盤點證明</th></tr></thead>
    <tbody>$matrixRowsHtml</tbody>
  </table>
  $scannedDirsHtml
  $keySvcHtml
  $iisOverviewHtml
  $otherCustomHtml

  <h2>2. 停用【$targetAcc】與防鎖死檢核（Anti-Lockout Gate &amp; 外部連線）</h2>
  <h3>停用前安全通行證（全數「通過」或人工排除警告後方可停用帳號）</h3>
  <table class="data">
    <thead><tr><th style="width:230px">安全關卡</th><th style="width:90px">狀態</th><th>檢核明細</th></tr></thead>
    <tbody>$gateRowsHtml</tbody>
  </table>

  <h3>停用／更換管理者必查事項明細</h3>
  <table class="data">
    <thead><tr><th style="width:115px">處理層級</th><th style="width:155px">檢查類別</th><th style="width:270px">目前現況</th><th>停用前建議處置</th></tr></thead>
    <tbody>$disRowsHtml</tbody>
  </table>

  $runtimeHtml

  <h3>近 $($ev.LookbackDays) 天外部來源成功登入紀錄（Event ID 4624）</h3>
  <table class="data">
    <thead><tr><th style="width:140px">來源 IP</th><th style="width:150px">來源主機名</th><th>登入類型</th><th style="width:80px">次數</th><th style="width:155px">最後登入時間</th></tr></thead>
    <tbody>$evRowsHtml</tbody>
  </table>

  <h3>近 $($ev.LookbackDays) 天登入失敗紀錄（Event ID 4625 — 爆破攻擊與漏改服務偵測）</h3>
  <table class="data">
    <thead><tr><th style="width:140px">來源 IP</th><th style="width:150px">來源主機名</th><th style="width:170px">登入類型</th><th>失敗原因</th><th style="width:190px">次數與最後時間</th></tr></thead>
    <tbody>$evFailRowsHtml</tbody>
  </table>

  <h2>3. 管理者帳號健康度、帳號衛生與密碼原則（ISO 27001 / CIS 基準）</h2>
  <h3>Administrators 群組成員與密碼使用天數</h3>
  <table class="data">
    <thead><tr><th>管理者帳號</th><th style="width:70px">來源</th><th style="width:110px">健康狀態</th><th style="width:150px">密碼上次更換時間</th><th style="width:95px">已用天數</th><th style="width:115px">密碼永不過期</th><th style="width:150px">上次登入時間</th></tr></thead>
    <tbody>$adminRowsHtml</tbody>
  </table>

  <h3>系統密碼原則、帳號衛生與稽核原則（來源：<code>$(Escape-Html $pp.Source)</code>）</h3>
  <table class="data">
    <thead><tr><th style="width:205px">原則與合規項目</th><th style="width:210px">目前設定值</th><th style="width:115px">檢核結果</th><th>ISO 27001 / CIS 實務基準</th></tr></thead>
    <tbody>$polRowsHtml</tbody>
  </table>

  <h2>4. 建議變更作業步驟（SOP）</h2>
  <ol class="sop">$sopLiHtml</ol>
  $extraNotesHtml

  <h2>5. ISO 27001 變更紀錄與簽核欄（列印 PDF 歸檔用）</h2>
  <table class="signoff">
    <tr>
      <td class="sk">本次變更類型</td>
      <td colspan="3">&#9744; 僅更換目標帳號密碼 &nbsp;&nbsp;&nbsp; &#9744; 停用原帳號並切換新管理者帳號 &nbsp;&nbsp;&nbsp; &#9744; 同步調整密碼原則</td>
    </tr>
    <tr>
      <td class="sk">變更後驗證結果</td>
      <td colspan="3">&#9744; 已執行 -PostCheck 且全數服務正常無 4625 異常 &nbsp;&nbsp;&nbsp; &#9744; 新密碼／新帳號實測登入正常 &nbsp;&nbsp;&nbsp; &#9744; 有異常（請註明於備註）</td>
    </tr>
    <tr>
      <td class="sk">執行人員 / 日期</td><td style="width:34%; height:44px"></td>
      <td class="sk">複核主管 / 日期</td><td style="width:34%"></td>
    </tr>
    <tr>
      <td class="sk">備註 / 變更單號</td><td colspan="3" style="height:40px"></td>
    </tr>
  </table>

  <details>
    <summary>展開原始唯讀盤點 JSON 佐證資料（已自動脫敏，供稽核留存）</summary>
    <div class="json-toolbar no-print">
      <span class="subtext">點擊右側按鈕即可一鍵複製完整脫敏 JSON 文字（所有疑似密碼皆已替換為 [REDACTED]）。</span>
      <button type="button" id="btnCopyJson" class="btn-copy" onclick="copyAuditJson()">一鍵複製完整 JSON</button>
    </div>
    <pre id="rawAuditJson">$rawPrettyJson</pre>
  </details>

  <div class="footer">
    <span>作業模式：純唯讀盤點（未異動任何主機設定）</span>
    <span>產出主機：$hostName ｜ 執行者：$(Escape-Html $sys.ExecutedBy)</span>
  </div>
</div>
<script>
function copyAuditJson() {
  var el = document.getElementById('rawAuditJson');
  var btn = document.getElementById('btnCopyJson');
  if (!el) return;
  var text = el.textContent || el.innerText || '';
  var done = function(ok) {
    if (!btn) return;
    if (ok) {
      btn.textContent = '已複製到剪貼簿 ✓';
      btn.className = 'btn-copy copied';
      setTimeout(function() {
        btn.textContent = '一鍵複製完整 JSON';
        btn.className = 'btn-copy';
      }, 2200);
    } else {
      alert('無法自動複製，請手動全選上方文字按 Ctrl+C 複製。');
    }
  };
  var fallbackCopy = function() {
    try {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.appendChild(ta);
      ta.focus();
      ta.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(ta);
      done(ok);
    } catch (e) { done(false); }
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function() { done(true); }, fallbackCopy);
  } else {
    fallbackCopy();
  }
}
</script>
</body>
</html>
"@
}

#endregion

#region 主程式流程

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Windows Server 帳號變更衝擊評估與防鎖死盤點工具 (純唯讀) " -ForegroundColor Cyan
Write-Host " 目標主機: $env:COMPUTERNAME | 盤點帳號: $TargetAccount | 回溯登入: $Days 天$(if($PostCheck){' | [變更後覆核模式]'})" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

if (-not (Test-IsAdmin)) {
    Write-Warn "偵測到目前「不是」以系統管理員身分 (Run as Administrator) 執行！"
    Write-Warn "部分敏感項目（如 IIS 設定、secedit 原則、4624/4625 事件記錄、排程）可能無法完整讀取。"
}

# 全盤唯讀掃描
$sysInfo  = Get-SystemAndAccountInfo -Target $TargetAccount
$svcInfo  = Get-ServiceDependencies -Target $TargetAccount
$iisInfo  = Get-IisDependencies -Target $TargetAccount
$taskInfo = Get-ScheduledTaskDependencies -Target $TargetAccount
$comInfo  = Get-ComPlusAndLogonDependencies -Target $TargetAccount
$sqlInfo  = Get-SqlServerDependencies -Target $TargetAccount -AllSqlServices $svcInfo.AllSqlServices
$evInfo   = Get-ExternalLogonHistory -Target $TargetAccount -LookbackDays $Days
$rtInfo   = Get-RuntimeAndShareDependencies -Target $TargetAccount
$pitInfo  = Get-DisableAccountPitfalls -Target $TargetAccount
$cfgInfo  = Get-ConfigAndScriptReferences -Target $TargetAccount -IisPaths $iisInfo.SitePhysicalPaths -TaskScripts $taskInfo.ReferencedScripts -ServiceDirs $svcInfo.ThirdPartyServiceDirs -ExtraPaths $ScanPaths
$otherCustInfo = Get-OtherCustomAccountDependencies -Target $TargetAccount -IisInfo $iisInfo
$postInfo = if ($PostCheck) { Get-PostChangeHealthCheck -Target $TargetAccount -Hours $PostCheckHours -SysInfo $sysInfo } else { $null }

$auditReport = [ordered]@{
    SystemInfo             = $sysInfo
    Services               = $svcInfo
    IIS                    = $iisInfo
    ScheduledTasks         = $taskInfo
    ComPlusAndLogon        = $comInfo
    SqlServer              = $sqlInfo
    EventLog4624           = $evInfo
    RuntimeAndShare        = $rtInfo
    DisableAccountPitfalls = $pitInfo
    ConfigScriptReferences = $cfgInfo
    OtherCustomAccounts    = $otherCustInfo
    PostChangeCheck        = $postInfo
}

# 顯示本機快速摘要
$ppSum = $sysInfo.PasswordPolicy
$ageDisplay = if ($sysInfo.TargetAccountDetail -and $null -ne $sysInfo.TargetAccountDetail.PasswordAgeDays) { "已用 $($sysInfo.TargetAccountDetail.PasswordAgeDays) 天, " } else { "" }
$targetPwdSetStr = if ($sysInfo.TargetAccountDetail) { "$($sysInfo.TargetAccountDetail.PasswordLastSet) (${ageDisplay}永不過期=$($sysInfo.TargetAccountDetail.PasswordNeverExpires))" } else { "非本機帳號或找不到" }
$complexDisplay = if ($null -eq $ppSum.PasswordComplexity) { "需管理員權限" } elseif ($ppSum.PasswordComplexity) { "已啟用" } else { "未啟用" }
$maxAgeDisplay = if ($null -eq $ppSum.MaximumPasswordAgeDays) { "未知" } elseif ($ppSum.MaximumPasswordAgeDays -le 0) { "無限制" } else { "$($ppSum.MaximumPasswordAgeDays)天" }
Write-Host ""
Write-Host "---------------- 帳號、防鎖死與密碼原則摘要 ----------------" -ForegroundColor White
Write-Host "  Administrators 群組人數 : 共 $($sysInfo.AdminTotalCount) 位 (啟用 $($sysInfo.AdminEnabledCount) 位 / 健康備援 $($sysInfo.HealthyBackupAdminCount) 位)"
Write-Host "  目標帳號密碼上次更換    : $targetPwdSetStr"
Write-Host "  系統密碼原則            : 最短長度=$($ppSum.MinimumPasswordLength) | 複雜度=$complexDisplay | 最長期限=$maxAgeDisplay | 歷程=$($ppSum.PasswordHistoryCount)次 | 鎖定閾值=$($ppSum.LockoutThreshold)次"
Write-Host "  RDP / 稽核原則          : Port=$($ppSum.RdpPort) (NLA=$($ppSum.RdpNlaEnabled)) | Logon 稽核=$($ppSum.LogonAuditSetting)"
Write-Host "------------------- 相依性與風險快速摘要 -------------------" -ForegroundColor White
Write-Host "  相依 Windows 服務       : $(@($svcInfo.MatchedServices).Count) 個 (已掃描全機 $($svcInfo.TotalServicesScanned) 個服務)"
Write-Host "  偵測 MSSQL 執行個體     : $(@($sqlInfo.InstancesAudited).Count) 個"
Write-Host "  相依 IIS 集區/站台設定  : $(@($iisInfo.AppPoolsUsingTarget).Count + @($iisInfo.VirtualDirsUsingTarget).Count + @($iisInfo.AnonAuthUsingTarget).Count + @($iisInfo.SharedConfigUsingTarget).Count) 項 (已掃 $($iisInfo.TotalAppPoolsScanned) 集區 / $($iisInfo.TotalSitesScanned) 站台)"
Write-Host "  相依工作排程            : $(@($taskInfo.MatchedTasks).Count) 個 (已掃 $($taskInfo.TotalTasksScanned) 個排程)"
Write-Host "  桌面常駐業務程式        : $(@($rtInfo.RunningNonSystemProcesses).Count) 個 | SMB 專屬共用: $(@($rtInfo.SmbSharesDirectToTarget).Count) 個"
Write-Host "  近 $Days 天登入紀錄     : 4624 外部 IP $(@($evInfo.ExternalIPs).Count) 個 (背景服務/排程登入 $($evInfo.BackgroundAutoLogonCount) 筆) | 4625 失敗 $($evInfo.FailedTotalEvents) 筆"
Write-Host "  設定檔/腳本掃描         : 已掃 $(@($cfgInfo.ScannedDirs).Count) 目錄 / $($cfgInfo.TotalFilesScanned) 檔，命中 $(@($cfgInfo.Findings).Count) 處"
Write-Host "  其他自訂帳號綁定服務    : $(@($otherCustInfo.Dependencies).Count) 項$(if(@($otherCustInfo.UniqueCustomAccounts).Count -gt 0){' (帳號: ' + ($otherCustInfo.UniqueCustomAccounts -join ', ') + ')'})"
if ($postInfo) {
    Write-Host "  [變更後覆核]            : 停止自動服務 $(@($postInfo.StoppedAutoServices).Count) 個 | 近 $($postInfo.LookbackHours)h 4625 失敗 $(@($postInfo.RecentFailedLogons4625).Count) 筆" -ForegroundColor $(if($postInfo.OverallHealthy){'Green'}else{'Red'})
}
Write-Host "------------------------------------------------------------" -ForegroundColor White

# 決定是否呼叫 Gemini API (預設不彈出 Read-Host 視窗，避免在 PowerShell ISE 按「取消」導致整個腳本中止)
$aiResult = $null
if (-not $Offline) {
    $effectiveKey = $GeminiApiKey
    if ([string]::IsNullOrWhiteSpace($effectiveKey) -and -not [string]::IsNullOrWhiteSpace($env:GEMINI_API_KEY)) {
        $effectiveKey = $env:GEMINI_API_KEY
    }
    if ([string]::IsNullOrWhiteSpace($effectiveKey) -and $UseAI) {
        Write-Host ""
        Write-Host "已指定 -UseAI，請輸入 Gemini API Key（在 PowerShell ISE 中留空按「確定」可略過）：" -ForegroundColor Yellow
        $secKey = $null
        try {
            $secKey = Read-Host "請貼上 Gemini API Key (輸入隱藏)" -AsSecureString
        } catch {
            $secKey = $null
        }
        if ($null -ne $secKey -and $secKey.Length -gt 0) {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secKey)
            try { $effectiveKey = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveKey)) {
        $aiResult = Invoke-GeminiAnalysis -AuditData $auditReport -ApiKey $effectiveKey.Trim() -Model $GeminiModel
        # 用完立即清除記憶體中的 Key 變數
        $effectiveKey = $null
    } else {
        Write-Step "未設定 Gemini API Key，直接產出完整本機規則判別報告（如需加做 AI 補充判讀，可先設 `$env:GEMINI_API_KEY 或加 -UseAI）。"
    }
}

# 決定輸出資料夾
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = (Get-Location).Path
    # 若從 System32 啟動 (系統管理員預設目錄)，改存到桌面比較好找
    if ($OutputDir -like "$env:windir*") {
        $desktop = [Environment]::GetFolderPath("Desktop")
        if (Test-Path $desktop) { $OutputDir = $desktop } else { $OutputDir = $env:TEMP }
    }
}
if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$ts = (Get-Date).ToString("yyyyMMdd_HHmmss")
$safeAccount = ($TargetAccount -replace '[^a-zA-Z0-9_\-]', '_')
$jsonFile = Join-Path $OutputDir "AuditReport_$($env:COMPUTERNAME)_${safeAccount}_${ts}.json"
$htmlFile = Join-Path $OutputDir "AuditReport_$($env:COMPUTERNAME)_${safeAccount}_${ts}.html"

$utf8Bom = New-Object System.Text.UTF8Encoding($true)
[System.IO.File]::WriteAllText($jsonFile, ($auditReport | ConvertTo-Json -Depth 8), $utf8Bom)
[System.IO.File]::WriteAllText($htmlFile, (New-HtmlReport -AuditData $auditReport -AiResult $aiResult), $utf8Bom)

Write-Host ""
Write-Ok "盤點完成！報告已產生（純唯讀作業，未修改任何系統設定）："
Write-Host "  HTML 視覺化報告 : $htmlFile" -ForegroundColor Green
Write-Host "  脫敏 JSON 佐證  : $jsonFile" -ForegroundColor Green
Write-Host ""

if (-not $NoOpen -and [Environment]::UserInteractive) {
    try {
        Write-Step "正在自動開啟 HTML 報告..."
        Start-Process -FilePath $htmlFile -ErrorAction Stop
    } catch {
        Write-Warn "無法自動開啟瀏覽器（可能是無桌面環境或未設定預設瀏覽器），請手動開啟：$htmlFile"
    }
}

#endregion
