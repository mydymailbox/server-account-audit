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
.PARAMETER Offline
    純離線模式：不詢問也不呼叫 Gemini API，僅產出本機脫敏 JSON 與基礎 HTML 報告
.PARAMETER OutputDir
    報告輸出目錄 (預設: 當前目錄，若無權限則改至桌面或暫存資料夾)
.PARAMETER NoOpen
    不要在盤點完成後自動以瀏覽器開啟 HTML 報告 (批次自動化執行時可用)
.EXAMPLE
    # 從 GitHub 一行直接執行 (互動式安全輸入 Gemini API Key，完成後自動開啟報告)
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $wc = New-Object Net.WebClient; $wc.Encoding = [Text.Encoding]::UTF8
    & ([scriptblock]::Create($wc.DownloadString('https://raw.githubusercontent.com/mydymailbox/server-account-audit/main/windows/Audit-WinAccount.ps1')))
.EXAMPLE
    # 搭配環境變數執行，檢查特定帳號並回溯 60 天登入紀錄
    $env:GEMINI_API_KEY = "AIza..."
    .\Audit-WinAccount.ps1 -TargetAccount "Administrator" -Days 60
.EXAMPLE
    # 純離線掃描 (不連 AI，只產出報告)
    .\Audit-WinAccount.ps1 -TargetAccount "Administrator" -Offline
#>

[CmdletBinding()]
param(
    [string]$TargetAccount = "Administrator",
    [int]$Days = 30,
    [string]$GeminiApiKey = "",
    [string]$GeminiModel = "gemini-2.5-flash",
    [string[]]$ScanPaths = @(),
    [switch]$Offline,
    [string]$OutputDir = "",
    [switch]$NoOpen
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

#endregion

#region 1. 系統、管理者盤點、密碼上次更換時間與密碼原則

function Get-PasswordPolicyInfo {
    Write-Step "盤點本機密碼原則與帳戶鎖定原則 (ISO 27001 合規參考值)..."
    $policy = [ordered]@{
        Source                 = ""
        MinimumPasswordLength  = $null
        PasswordComplexity     = $null
        MaximumPasswordAgeDays = $null
        MinimumPasswordAgeDays = $null
        PasswordHistoryCount   = $null
        LockoutThreshold       = $null
        LockoutDurationMin     = $null
        LockoutResetMin        = $null
        ClearTextPassword      = $null
        NewAdministratorName   = $null
        EnableAdminAccount     = $null
        NetAccountsRaw         = ""
    }

    # 取得 net accounts 原始輸出作為雙重參考 (支援本機與網域原則顯示)
    try {
        $netOut = (net accounts 2>$null) -join "`n"
        $policy.NetAccountsRaw = $netOut
    } catch {}

    # 優先透過 secedit 唯讀匯出標準英文鍵值，避免中英文語系差異造成解析失敗
    $tmpCfg = Join-Path $env:TEMP ("secpol_audit_" + [guid]::NewGuid().ToString("N") + ".inf")
    try {
        if (Test-IsAdmin) {
            $null = secedit /export /cfg $tmpCfg /areas SECURITYPOLICY /quiet 2>$null
            if (Test-Path $tmpCfg) {
                $policy.Source = "secedit (SECURITYPOLICY)"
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
            if ($line -match '(Minimum password length|密碼最短長度).*?:\s*(\d+)') {
                $policy.MinimumPasswordLength = [int]$Matches[2]
            } elseif ($line -match '(Maximum password age|密碼最長(?:使用期限|存留期)).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.MaximumPasswordAgeDays = if ($val -match '^\d+$') { [int]$val } else { -1 }
            } elseif ($line -match '(Minimum password age|密碼最短(?:使用期限|存留期)).*?:\s*(\d+)') {
                $policy.MinimumPasswordAgeDays = [int]$Matches[2]
            } elseif ($line -match '(Length of password history|密碼歷程記錄).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.PasswordHistoryCount = if ($val -match '^\d+$') { [int]$val } else { 0 }
            } elseif ($line -match '(Lockout threshold|鎖定(?:閾值|臨界值)).*?:\s*(\S+)') {
                $val = $Matches[2]
                $policy.LockoutThreshold = if ($val -match '^\d+$') { [int]$val } else { 0 }
            } elseif ($line -match '(Lockout duration|鎖定期間).*?:\s*(\d+)') {
                $policy.LockoutDurationMin = [int]$Matches[2]
            } elseif ($line -match '(Lockout observation window|鎖定觀察).*?:\s*(\d+)') {
                $policy.LockoutResetMin = [int]$Matches[2]
            }
        }
    }

    return $policy
}

function Get-LocalUserPasswordDetails {
    # 收集每個本機帳號的密碼上次更換時間、已用天數、密碼永不過期、上次登入時間
    $map = @{}
    $now = Get-Date

    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        try {
            $users = Get-LocalUser -ErrorAction Stop
            foreach ($u in $users) {
                $pwdLastSet = $u.PasswordLastSet
                $ageDays = if ($null -ne $pwdLastSet) { [math]::Round(($now - $pwdLastSet).TotalDays, 1) } else { $null }
                $map[$u.Name.ToLower()] = [ordered]@{
                    Enabled              = [bool]$u.Enabled
                    PasswordLastSet      = if ($null -ne $pwdLastSet) { $pwdLastSet.ToString("yyyy-MM-dd HH:mm:ss") } else { "從未設定或無法讀取" }
                    PasswordAgeDays      = $ageDays
                    PasswordExpires      = if ($null -ne $u.PasswordExpires) { $u.PasswordExpires.ToString("yyyy-MM-dd HH:mm:ss") } else { "永不過期 / 未到期" }
                    PasswordNeverExpires = ($null -eq $u.PasswordExpires)
                    LastLogon            = if ($null -ne $u.LastLogon) { $u.LastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { "無紀錄" }
                }
            }
            return $map
        } catch {}
    }

    # 相容舊版 Windows Server 2012 R2 (使用 ADSI WinNT)
    try {
        $comp = [ADSI]"WinNT://$env:COMPUTERNAME"
        foreach ($child in $comp.Children) {
            if ($child.SchemaClassName -eq "User") {
                $uname = "$($child.Name)"
                $flags = [int]$child.UserFlags.Value
                $disabled = (($flags -band 0x0002) -ne 0)
                $neverExp = (($flags -band 0x10000) -ne 0)
                $ageSec = $null
                try { $ageSec = [double]$child.PasswordAge.Value } catch {}
                $pwdLastSetStr = "從未設定或無法讀取"
                $ageDays = $null
                if ($null -ne $ageSec -and $ageSec -gt 0) {
                    $dt = $now.AddSeconds(-$ageSec)
                    $pwdLastSetStr = $dt.ToString("yyyy-MM-dd HH:mm:ss")
                    $ageDays = [math]::Round($ageSec / 86400, 1)
                }
                $lastLogonStr = "無紀錄"
                try {
                    if ($child.LastLogin.Value) { $lastLogonStr = ([datetime]$child.LastLogin.Value).ToString("yyyy-MM-dd HH:mm:ss") }
                } catch {}
                $map[$uname.ToLower()] = [ordered]@{
                    Enabled              = (-not $disabled)
                    PasswordLastSet      = $pwdLastSetStr
                    PasswordAgeDays      = $ageDays
                    PasswordExpires      = if ($neverExp) { "永不過期" } else { "依原則計算" }
                    PasswordNeverExpires = $neverExp
                    LastLogon            = $lastLogonStr
                }
            }
        }
    } catch {
        Write-Warn "無法透過 ADSI 讀取本機帳號密碼時間: $($_.Exception.Message)"
    }

    return $map
}

function Get-SystemAndAccountInfo {
    param([string]$Target)
    Write-Step "盤點系統資訊、本機管理者數量、密碼上次更換時間與 Administrators 群組..."
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $pwdDetailMap = Get-LocalUserPasswordDetails
    $pwdPolicy = Get-PasswordPolicyInfo

    $localUsers = @()
    $localUserByName = @{}
    $targetUserObj = $null
    $builtInAdminObj = $null
    try {
        $wmiUsers = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction Stop
        foreach ($u in $wmiUsers) {
            $isBuiltInAdmin = ($u.SID -like "S-1-5-21-*-500")
            $pd = $pwdDetailMap[$u.Name.ToLower()]
            $item = [ordered]@{
                Name                 = $u.Name
                FullName             = $u.FullName
                SID                  = $u.SID
                IsBuiltInAdmin       = $isBuiltInAdmin
                Enabled              = if ($pd) { $pd.Enabled } else { (-not $u.Disabled) }
                Disabled             = [bool]$u.Disabled
                PasswordLastSet      = if ($pd) { $pd.PasswordLastSet } else { "無法讀取" }
                PasswordAgeDays      = if ($pd) { $pd.PasswordAgeDays } else { $null }
                PasswordNeverExpires = if ($pd) { $pd.PasswordNeverExpires } else { (-not $u.PasswordExpires) }
                PasswordExpires      = if ($pd) { $pd.PasswordExpires } else { "" }
                LastLogon            = if ($pd) { $pd.LastLogon } else { "無法讀取" }
                Status               = $u.Status
            }
            $localUsers += $item
            $localUserByName[$u.Name.ToLower()] = $item
            if ($isBuiltInAdmin) { $builtInAdminObj = $item }
            if ($u.Name -ieq $Target) { $targetUserObj = $item }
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
                $adminMembers += [ordered]@{
                    Name                 = $m.Name
                    ShortName            = $shortName
                    ObjectClass          = "$($m.ObjectClass)"
                    PrincipalSource      = "$($m.PrincipalSource)"
                    IsTarget             = (Test-AccountMatch -Candidate $m.Name -Target $Target)
                    IsBuiltInAdmin       = if ($lu) { $lu.IsBuiltInAdmin } else { $false }
                    Enabled              = if ($lu) { $lu.Enabled } else { $true }
                    PasswordLastSet      = if ($lu) { $lu.PasswordLastSet } else { "(網域/群組帳號請查 AD)" }
                    PasswordAgeDays      = if ($lu) { $lu.PasswordAgeDays } else { $null }
                    PasswordNeverExpires = if ($lu) { $lu.PasswordNeverExpires } else { $null }
                    LastLogon            = if ($lu) { $lu.LastLogon } else { "(網域/群組)" }
                }
            }
        } else {
            # 相容舊版 Windows Server 2012 R2 (使用 ADSI)
            $group = [ADSI]"WinNT://$env:COMPUTERNAME/Administrators,group"
            foreach ($m in @($group.Invoke("Members"))) {
                $path = $m.GetType().InvokeMember("ADsPath", 'GetProperty', $null, $m, $null)
                $name = ($path -replace '^WinNT://', '').Replace('/', '\')
                $shortName = ($name -split '\\')[-1]
                $lu = if ($localUserByName.ContainsKey($shortName.ToLower())) { $localUserByName[$shortName.ToLower()] } else { $null }
                $adminMembers += [ordered]@{
                    Name                 = $name
                    ShortName            = $shortName
                    ObjectClass          = "Unknown"
                    PrincipalSource      = if ($lu) { "Local" } else { "Domain/ADSI" }
                    IsTarget             = (Test-AccountMatch -Candidate $name -Target $Target)
                    IsBuiltInAdmin       = if ($lu) { $lu.IsBuiltInAdmin } else { $false }
                    Enabled              = if ($lu) { $lu.Enabled } else { $true }
                    PasswordLastSet      = if ($lu) { $lu.PasswordLastSet } else { "(網域/群組帳號請查 AD)" }
                    PasswordAgeDays      = if ($lu) { $lu.PasswordAgeDays } else { $null }
                    PasswordNeverExpires = if ($lu) { $lu.PasswordNeverExpires } else { $null }
                    LastLogon            = if ($lu) { $lu.LastLogon } else { "(網域/群組)" }
                }
            }
        }
    } catch {
        Write-Warn "無法讀取 Administrators 群組成員: $($_.Exception.Message)"
    }

    $totalAdmins = @($adminMembers).Count
    $enabledAdmins = @($adminMembers | Where-Object { $_.Enabled -eq $true }).Count
    $otherEnabledAdmins = @($adminMembers | Where-Object { (-not $_.IsTarget) -and ($_.Enabled -eq $true) }).Count

    return [ordered]@{
        Hostname               = $env:COMPUTERNAME
        Domain                 = if ($cs) { $cs.Domain } else { $env:USERDOMAIN }
        PartOfDomain           = if ($cs) { [bool]$cs.PartOfDomain } else { $false }
        OSCaption              = if ($os) { $os.Caption } else { "Unknown" }
        OSVersion              = if ($os) { $os.Version } else { "Unknown" }
        LastBootUpTime         = if ($os -and $os.LastBootUpTime) { $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss") } else { "Unknown" }
        ScanTime               = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
        ExecutedBy             = "$env:USERDOMAIN\$env:USERNAME"
        IsElevatedAdmin        = (Test-IsAdmin)
        TargetAccount          = $Target
        TargetAccountDetail    = $targetUserObj
        BuiltInAdminDetail     = $builtInAdminObj
        LocalUsersTotalCount   = @($localUsers).Count
        LocalUsersEnabledCount = @($localUsers | Where-Object { $_.Enabled -eq $true }).Count
        AdminTotalCount        = $totalAdmins
        AdminEnabledCount      = $enabledAdmins
        OtherEnabledAdminCount = $otherEnabledAdmins
        OtherAdminCount        = @($adminMembers | Where-Object { -not $_.IsTarget }).Count
        AdministratorsGroup    = $adminMembers
        PasswordPolicy         = $pwdPolicy
    }
}

#endregion

#region 2. Windows 服務盤點 (含 SQL Server 標記)

function Get-ServiceDependencies {
    param([string]$Target)
    Write-Step "盤點 Windows Services (含 MSSQL / SQL Agent / 第三方服務)..."
    $matched = @()
    $sqlServices = @()
    try {
        $services = Get-CimInstance Win32_Service -ErrorAction Stop
        foreach ($svc in $services) {
            $isSql = ($svc.Name -match '(?i)^(MSSQL|SQLSERVERAGENT|SQLBrowser|SQLWriter|ReportServer|MSOLAP|MsDtsServer|SSIS)')
            if ($isSql) {
                $sqlServices += [ordered]@{
                    Name        = $svc.Name
                    DisplayName = $svc.DisplayName
                    StartName   = $svc.StartName
                    StartMode   = $svc.StartMode
                    State       = $svc.State
                    UsesTarget  = (Test-AccountMatch -Candidate $svc.StartName -Target $Target)
                }
            }
            if (Test-AccountMatch -Candidate $svc.StartName -Target $Target) {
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
        MatchedServices = $matched
        AllSqlServices  = $sqlServices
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

        # 應用程式集區
        $pools = $xml.SelectNodes("//system.applicationHost/applicationPools/add")
        foreach ($p in $pools) {
            $pm = $p.SelectSingleNode("processModel")
            $idType = if ($pm -and $pm.identityType) { $pm.identityType } else { "ApplicationPoolIdentity" }
            $user = if ($pm -and $pm.userName) { $pm.userName } else { "" }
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

        # 網站與虛擬目錄 (Connect As / 實體路徑認證)
        $sites = $xml.SelectNodes("//system.applicationHost/sites/site")
        foreach ($s in $sites) {
            $siteName = $s.name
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
    Write-Step "盤點工作排程器 (Task Scheduler)..."
    $matchedTasks = @()
    $referencedScripts = @()

    try {
        if (Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) {
            $tasks = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike "\Microsoft\*" }
            foreach ($t in $tasks) {
                $userId = $t.Principal.UserId
                $logonType = "$($t.Principal.LogonType)"
                $actionsText = @()
                foreach ($a in $t.Actions) {
                    $exec = "$($a.Execute) $($a.Arguments)".Trim()
                    if (-not [string]::IsNullOrWhiteSpace($exec)) {
                        $actionsText += (Protect-SensitiveText $exec)
                        # 擷取可能被引用的腳本檔案，稍後做內容掃描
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
                if ($userMatch -or $pathMatch) {
                    $matchedTasks += [ordered]@{
                        TaskName          = $t.TaskName
                        TaskPath          = $t.TaskPath
                        State             = "$($t.State)"
                        RunAsUser         = $userId
                        LogonType         = $logonType
                        StoresPassword    = ($logonType -eq "Password")
                        ReferencesProfile = $pathMatch
                        Actions           = $joinedAction
                    }
                }
            }
        } else {
            Write-Warn "此系統無 Get-ScheduledTask Cmdlet，改以 schtasks 簡易掃描..."
            $csv = schtasks /query /fo CSV /v 2>$null | ConvertFrom-Csv
            foreach ($row in $csv) {
                if ($row.TaskName -notlike "\Microsoft\*" -and (Test-AccountMatch -Candidate $row.'Run As User' -Target $Target)) {
                    $matchedTasks += [ordered]@{
                        TaskName       = $row.TaskName
                        TaskPath       = ""
                        State          = $row.Status
                        RunAsUser      = $row.'Run As User'
                        LogonType      = "Unknown (schtasks)"
                        StoresPassword = $true
                        Actions        = (Protect-SensitiveText $row.'Task To Run')
                    }
                }
            }
        }
    } catch {
        Write-Warn "盤點工作排程器失敗: $($_.Exception.Message)"
    }

    return [ordered]@{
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

    # 永久網路磁碟機 (目前登入者 HKCU\Network)
    $mappedDrives = @()
    try {
        if (Test-Path "HKCU:\Network") {
            Get-ChildItem "HKCU:\Network" | ForEach-Object {
                $props = Get-ItemProperty $_.PSPath
                $mappedDrives += [ordered]@{
                    Drive      = $_.PSChildName
                    RemotePath = $props.RemotePath
                    UserName   = $props.UserName
                }
            }
        }
    } catch {}

    return [ordered]@{
        ComPlusApps          = $comApps
        AutoAdminLogon       = $autoLogon
        CredentialManager    = $storedCreds
        PersistentNetDrives  = $mappedDrives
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

#region 7. 停用帳號防雷：Event ID 4624 外部登入追蹤 & 使用者環境檢查

function Get-ExternalLogonHistory {
    param(
        [string]$Target,
        [int]$LookbackDays
    )
    Write-Step "分析過去 $LookbackDays 天 Windows 安全性登入紀錄 (Event ID 4624)，追蹤外部系統相依..."
    $summary = [ordered]@{
        LookbackDays  = $LookbackDays
        TotalEvents   = 0
        ExternalIPs   = @()
        GroupedLogons = @()
        Note          = ""
    }

    if (-not (Test-IsAdmin)) {
        $summary.Note = "非系統管理員權限執行，無法讀取 Security Event Log"
        return $summary
    }

    try {
        $msAgo = [int64]$LookbackDays * 24 * 60 * 60 * 1000
        $escapedTarget = [System.Security.SecurityElement]::Escape($Target)
        # 在 Event Log 引擎層直接過濾 EventID 4624 與目標帳號名稱，避免大量效能消耗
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
        $summary.GroupedLogons = @($buckets.Values | Sort-Object -Property Count -Descending | Select-Object -First 40)
    } catch {
        if ($_.Exception.Message -match "No events were found|找不到任何事件") {
            $summary.Note = "過去 $LookbackDays 天內無此帳號的 Event ID 4624 紀錄 (或未開啟稽核登入原則)"
        } else {
            $summary.Note = "讀取 Security Log 發生例外: $($_.Exception.Message)"
            Write-Warn $summary.Note
        }
    }

    return $summary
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
        [string[]]$ExtraPaths
    )
    Write-Step "掃描設定檔與腳本中的硬編碼帳號/路徑參照 (已啟用密碼自動脫敏)..."
    $allowedExt = @(".config", ".json", ".xml", ".ini", ".env", ".ps1", ".bat", ".cmd", ".vbs", ".py", ".conf", ".yaml", ".yml")
    $findings = @()
    $scannedFiles = @{}

    $searchDirs = @()
    if (Test-Path "C:\inetpub\wwwroot") { $searchDirs += "C:\inetpub\wwwroot" }
    foreach ($p in $IisPaths) {
        if ((Test-Path $p) -and ($searchDirs -notcontains $p)) { $searchDirs += $p }
    }
    foreach ($p in $ExtraPaths) {
        if ((Test-Path $p) -and ($searchDirs -notcontains $p)) { $searchDirs += $p }
    }

    $candidateFiles = @()
    # 先加入排程器明確指到的腳本
    foreach ($sf in $TaskScripts) {
        if ((Test-Path $sf) -and (-not $scannedFiles.ContainsKey($sf))) {
            $scannedFiles[$sf] = $true
            $candidateFiles += (Get-Item $sf -ErrorAction SilentlyContinue)
        }
    }

    # 掃描目錄 (限制單檔 < 1MB 與最多 300 檔，確保正式機低負載)
    foreach ($dir in $searchDirs) {
        try {
            $files = Get-ChildItem -Path $dir -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { ($allowedExt -contains $_.Extension.ToLower()) -and ($_.Length -lt 1048576) } |
                Select-Object -First 200
            foreach ($f in $files) {
                if (-not $scannedFiles.ContainsKey($f.FullName)) {
                    $scannedFiles[$f.FullName] = $true
                    $candidateFiles += $f
                }
            }
        } catch {}
    }

    $escapedTarget = [regex]::Escape($Target)
    $regexPattern = "(?i)(\b$escapedTarget\b|C:\\Users\\$escapedTarget\\)"

    foreach ($file in $candidateFiles) {
        if ($findings.Count -ge 60) { break }
        try {
            $matches = Select-String -Path $file.FullName -Pattern $regexPattern -ErrorAction SilentlyContinue | Select-Object -First 5
            foreach ($m in $matches) {
                $findings += [ordered]@{
                    FilePath        = $file.FullName
                    LineNumber      = $m.LineNumber
                    SanitizedSnippet= (Protect-SensitiveText $m.Line.Trim())
                }
            }
        } catch {}
    }

    return $findings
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
    $uri = "https://generativelanguage.googleapis.com/v1beta/models/${Model}:generateContent?key=${ApiKey}"

    try {
        # 使用 HttpWebRequest 確保 Windows PowerShell 5.1 完整保留 UTF-8 中文編碼不亂碼
        $req = [System.Net.HttpWebRequest]::Create($uri)
        $req.Method = "POST"
        $req.ContentType = "application/json; charset=utf-8"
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

#region 10. 產生單檔互動式繁體中文 HTML 報告

function New-HtmlReport {
    param(
        [hashtable]$AuditData,
        $AiResult
    )
    $sys = $AuditData.SystemInfo
    $hostName = Escape-Html $sys.Hostname
    $targetAcc = Escape-Html $sys.TargetAccount
    $scanTime = Escape-Html $sys.ScanTime

    $riskBadge = "<span class='badge badge-gray'>純本機模式 (未啟用 AI)</span>"
    $aiSectionHtml = "<div class='card'><p class='muted'>本次以離線模式執行或未提供 Gemini API Key。您仍可檢視下方「完整本機盤點原始明細」，或將同目錄產出的 JSON 檔案提供給 AI 進一步判讀。</p></div>"

    if ($null -ne $AiResult) {
        $rl = "$($AiResult.overall_risk_level)"
        $badgeClass = switch -Regex ($rl) {
            "高" { "badge-red" }
            "中" { "badge-yellow" }
            default { "badge-green" }
        }
        $riskBadge = "<span class='badge $badgeClass'>AI 綜合風險等級：$(Escape-Html $rl)</span>"

        # 1. 改密碼影響表
        $pwdRows = ""
        if (@($AiResult.password_change_impacts).Count -eq 0) {
            $pwdRows = "<tr><td colspan='5' class='empty'>未發現因更換密碼會直接中斷的本機服務或排程項目。</td></tr>"
        } else {
            foreach ($i in $AiResult.password_change_impacts) {
                $sc = if ("$($i.severity)" -match "紅") { "badge-red" } elseif ("$($i.severity)" -match "黃") { "badge-yellow" } else { "badge-green" }
                $pwdRows += "<tr><td><span class='badge $sc'>$(Escape-Html $i.severity)</span></td><td>$(Escape-Html $i.category)</td><td><strong>$(Escape-Html $i.item_name)</strong></td><td>$(Escape-Html $i.timing)</td><td>$(Escape-Html $i.action_required)</td></tr>"
            }
        }

        # 2. 停用帳號影響表
        $disRows = ""
        if (@($AiResult.disable_account_impacts).Count -eq 0) {
            $disRows = "<tr><td colspan='5' class='empty'>未發現額外的帳號停用阻礙項目。</td></tr>"
        } else {
            foreach ($i in $AiResult.disable_account_impacts) {
                $sc = if ("$($i.severity)" -match "紅") { "badge-red" } elseif ("$($i.severity)" -match "黃") { "badge-yellow" } else { "badge-green" }
                $disRows += "<tr><td><span class='badge $sc'>$(Escape-Html $i.severity)</span></td><td>$(Escape-Html $i.category)</td><td><strong>$(Escape-Html $i.item_name)</strong></td><td>$(Escape-Html $i.risk_reason)</td><td>$(Escape-Html $i.action_required)</td></tr>"
            }
        }

        # 3. 外部登入警示
        $extRows = ""
        if (@($AiResult.external_access_alerts).Count -eq 0) {
            $extRows = "<tr><td colspan='3' class='empty'>過去 $($AuditData.EventLog4624.LookbackDays) 天內未發現異常外部來源 IP 使用此帳號登入。</td></tr>"
        } else {
            foreach ($e in $AiResult.external_access_alerts) {
                $extRows += "<tr><td><code>$(Escape-Html $e.source_ip)</code></td><td>$(Escape-Html $e.logon_type)</td><td>$(Escape-Html $e.analysis)</td></tr>"
            }
        }

        # 4. 腳本與設定檔判讀
        $cfgRows = ""
        if (@($AiResult.script_config_review).Count -gt 0) {
            foreach ($c in $AiResult.script_config_review) {
                $vc = if ("$($c.verdict)" -match "真實") { "badge-red" } elseif ("$($c.verdict)" -match "疑似") { "badge-yellow" } else { "badge-gray" }
                $cfgRows += "<tr><td><code>$(Escape-Html $c.file_path)</code></td><td><span class='badge $vc'>$(Escape-Html $c.verdict)</span></td><td>$(Escape-Html $c.reason)</td></tr>"
            }
            $cfgSection = "<h2>4. 設定檔與腳本硬編碼 AI 判讀</h2><table><thead><tr><th>檔案與行號</th><th>AI 判定</th><th>判讀理由</th></tr></thead><tbody>$cfgRows</tbody></table>"
        } else {
            $cfgSection = ""
        }

        # 5. SOP 與 ISO 27001 建議
        $sopItems = (@($AiResult.step_by_step_sop) | ForEach-Object { "<li>$(Escape-Html $_)</li>" }) -join ""
        $isoItems = (@($AiResult.iso27001_long_term_advice) | ForEach-Object { "<li>$(Escape-Html $_)</li>" }) -join ""

        # 0. ISO 27001 帳號與密碼原則 AI 檢核
        $polAiRows = ""
        if (@($AiResult.account_policy_compliance).Count -gt 0) {
            foreach ($p in $AiResult.account_policy_compliance) {
                $pc = if ("$($p.status)" -match "不合規|高風險") { "badge-red" } elseif ("$($p.status)" -match "建議|改善") { "badge-yellow" } else { "badge-green" }
                $polAiRows += "<tr><td><span class='badge $pc'>$(Escape-Html $p.status)</span></td><td><strong>$(Escape-Html $p.check_item)</strong></td><td><code>$(Escape-Html $p.current_value)</code></td><td>$(Escape-Html $p.iso27001_advice)</td></tr>"
            }
            $polAiSection = "<h2>AI 帳號與密碼原則合規檢核 (ISO 27001)</h2><table><thead><tr><th style='width:120px'>合規狀態</th><th style='width:200px'>檢核項目</th><th style='width:200px'>目前設定值</th><th>ISO 27001 建議</th></tr></thead><tbody>$polAiRows</tbody></table>"
        } else {
            $polAiSection = ""
        }

        $aiSectionHtml = @"
        <div class="card summary-box">
            <h3>AI 總體風險摘要</h3>
            <p>$(Escape-Html $AiResult.executive_summary)</p>
        </div>

        $polAiSection

        <h2>1. 情境 A：更換【$targetAcc】密碼時，必須同步修改的項目</h2>
        <table>
            <thead><tr><th style="width:130px">風險等級</th><th style="width:110px">類別</th><th style="width:180px">影響項目</th><th style="width:170px">中斷時機</th><th>建議修改方式</th></tr></thead>
            <tbody>$pwdRows</tbody>
        </table>

        <h2>2. 情境 B：停用【$targetAcc】並更換新管理者帳號，額外必查項目</h2>
        <table>
            <thead><tr><th style="width:130px">風險等級</th><th style="width:130px">類別</th><th style="width:180px">影響項目</th><th style="width:220px">潛在風險</th><th>停用前必做處置</th></tr></thead>
            <tbody>$disRows</tbody>
        </table>

        <h2>3. 外部系統連線追蹤 (Event ID 4624 分析)</h2>
        <table>
            <thead><tr><th style="width:160px">來源 IP</th><th style="width:200px">登入類型</th><th>AI 來源研判與確認建議</th></tr></thead>
            <tbody>$extRows</tbody>
        </table>

        $cfgSection

        <div class="grid-2">
            <div class="card">
                <h3>建議安全變更作業順序 (SOP)</h3>
                <ol>$sopItems</ol>
            </div>
            <div class="card">
                <h3>ISO 27001 長期治本建議</h3>
                <ul>$isoItems</ul>
            </div>
        </div>
"@
    }

    # 原始盤點統計卡片與帳號/密碼原則基準表 (離線模式也能直接一目了然)
    $svcCount = @($AuditData.Services.MatchedServices).Count
    $iisCount = @($AuditData.IIS.AppPoolsUsingTarget).Count + @($AuditData.IIS.VirtualDirsUsingTarget).Count + @($AuditData.IIS.AnonAuthUsingTarget).Count + @($AuditData.IIS.SharedConfigUsingTarget).Count
    $taskCount = @($AuditData.ScheduledTasks.MatchedTasks).Count
    $extIpCount = @($AuditData.EventLog4624.ExternalIPs).Count
    $sqlInstCount = @($AuditData.SqlServer.InstancesAudited).Count
    $cfgCount = @($AuditData.ConfigScriptReferences).Count
    $adminEnabledCount = $sys.AdminEnabledCount
    $adminTotalCount = $sys.AdminTotalCount
    $targetPwdAge = if ($sys.TargetAccountDetail -and $null -ne $sys.TargetAccountDetail.PasswordAgeDays) { "$($sys.TargetAccountDetail.PasswordAgeDays) 天" } else { "未知" }
    $targetPwdAgeWarn = ($sys.TargetAccountDetail -and $null -ne $sys.TargetAccountDetail.PasswordAgeDays -and $sys.TargetAccountDetail.PasswordAgeDays -gt 90)
    $rawPrettyJson = Escape-Html ($AuditData | ConvertTo-Json -Depth 8)

    # 組合 Administrators 群組成員與密碼年齡表
    $adminRowsHtml = ""
    foreach ($am in @($sys.AdministratorsGroup)) {
        $stBadge = if ($am.Enabled -eq $true) { "<span class='badge badge-green'>啟用中</span>" } else { "<span class='badge badge-gray'>已停用</span>" }
        $ageStr = if ($null -ne $am.PasswordAgeDays) {
            $ageCls = if ($am.PasswordAgeDays -gt 90) { "badge-red" } elseif ($am.PasswordAgeDays -gt 60) { "badge-yellow" } else { "badge-green" }
            "<span class='badge $ageCls'>$($am.PasswordAgeDays) 天前</span>"
        } else { "-" }
        $neverExpStr = if ($am.PasswordNeverExpires -eq $true) { "<span class='badge badge-red'>是 (永不過期)</span>" } elseif ($am.PasswordNeverExpires -eq $false) { "否" } else { "-" }
        $tagStr = ""
        if ($am.IsTarget) { $tagStr += " <span class='badge badge-yellow'>目標帳號</span>" }
        if ($am.IsBuiltInAdmin) { $tagStr += " <span class='badge badge-gray'>內建-500</span>" }
        $adminRowsHtml += "<tr><td><strong>$(Escape-Html $am.Name)</strong>$tagStr</td><td>$(Escape-Html $am.PrincipalSource)</td><td>$stBadge</td><td>$(Escape-Html $am.PasswordLastSet)</td><td>$ageStr</td><td>$neverExpStr</td><td>$(Escape-Html $am.LastLogon)</td></tr>"
    }
    if ([string]::IsNullOrWhiteSpace($adminRowsHtml)) {
        $adminRowsHtml = "<tr><td colspan='7' class='empty'>無法讀取 Administrators 群組成員</td></tr>"
    }

    # 組合密碼原則表
    $pp = $sys.PasswordPolicy
    $fmtVal = { param($v, $suffix) if ($null -eq $v) { "未讀取 (請以系統管理員執行)" } else { "$v$suffix" } }
    $maxAgeText = if ($null -eq $pp.MaximumPasswordAgeDays) { "未讀取" } elseif ($pp.MaximumPasswordAgeDays -le 0) { "無限制 (永不過期)" } else { "$($pp.MaximumPasswordAgeDays) 天" }
    $complexText = if ($null -eq $pp.PasswordComplexity) { "未讀取" } elseif ($pp.PasswordComplexity) { "已啟用" } else { "未啟用 (高風險)" }
    $lockoutText = if ($null -eq $pp.LockoutThreshold) { "未讀取" } elseif ($pp.LockoutThreshold -eq 0) { "0 (未啟用鎖定)" } else { "錯誤 $($pp.LockoutThreshold) 次鎖定" }
    $baselineHtml = @"
    <h2>0. 管理者帳號現況與系統密碼原則基準 (ISO 27001 參考值)</h2>
    <div class="card">
      <p style="margin-top:0">
        <strong>本機帳號總數：</strong>$($sys.LocalUsersTotalCount) 個（啟用 $($sys.LocalUsersEnabledCount) 個） ｜
        <strong>Administrators 群組成員：</strong>共 $adminTotalCount 位（啟用中 <strong>$adminEnabledCount</strong> 位，扣除目標帳號後剩餘啟用管理者 <strong>$($sys.OtherEnabledAdminCount)</strong> 位） ｜
        <strong>原則來源：</strong><code>$(Escape-Html $pp.Source)</code>
      </p>
      <table style="margin-bottom:14px">
        <thead><tr><th>管理者帳號</th><th>來源</th><th>狀態</th><th>密碼上次更換時間</th><th>已使用天數</th><th>密碼永不過期</th><th>上次登入時間</th></tr></thead>
        <tbody>$adminRowsHtml</tbody>
      </table>
      <table style="margin-bottom:0">
        <thead><tr><th>密碼最短長度</th><th>密碼複雜度</th><th>密碼最長期限</th><th>密碼最短期限</th><th>密碼歷程記錄</th><th>帳戶鎖定閾值</th><th>鎖定期間 / 重設</th></tr></thead>
        <tbody>
          <tr>
            <td>$(Escape-Html (& $fmtVal $pp.MinimumPasswordLength ' 碼'))</td>
            <td>$(Escape-Html $complexText)</td>
            <td>$(Escape-Html $maxAgeText)</td>
            <td>$(Escape-Html (& $fmtVal $pp.MinimumPasswordAgeDays ' 天'))</td>
            <td>$(Escape-Html (& $fmtVal $pp.PasswordHistoryCount ' 次'))</td>
            <td>$(Escape-Html $lockoutText)</td>
            <td>$(Escape-Html (& $fmtVal $pp.LockoutDurationMin ' 分')) / $(Escape-Html (& $fmtVal $pp.LockoutResetMin ' 分'))</td>
          </tr>
        </tbody>
      </table>
    </div>
"@

    return @"
<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>帳號相依性盤點報告 - $hostName ($targetAcc)</title>
<style>
  :root { --bg:#f4f6f9; --card:#ffffff; --text:#1e293b; --muted:#64748b; --border:#e2e8f0; --primary:#1d4ed8; }
  body { font-family: "Microsoft JhengHei", "Segoe UI", system-ui, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px; line-height:1.6; }
  .container { max-width:1180px; margin:0 auto; }
  .header { background:linear-gradient(135deg,#0f172a,#1e3a8a); color:#fff; padding:24px 28px; border-radius:12px; margin-bottom:20px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  .header h1 { margin:0 0 6px 0; font-size:22px; }
  .meta { font-size:13px; color:#cbd5e1; }
  .kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:22px; }
  .kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
  .kpi .label { font-size:12px; color:var(--muted); }
  .kpi .val { font-size:24px; font-weight:700; margin-top:4px; color:#0f172a; }
  .kpi.warn .val { color:#dc2626; }
  h2 { font-size:18px; margin:26px 0 10px; padding-left:10px; border-left:4px solid var(--primary); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:18px 20px; margin-bottom:16px; }
  .summary-box { border-left:4px solid #0284c7; background:#f0f9ff; }
  .grid-2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:16px; margin-top:20px; }
  table { width:100%; border-collapse:collapse; background:var(--card); border-radius:10px; overflow:hidden; border:1px solid var(--border); margin-bottom:16px; font-size:14px; }
  th, td { text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { background:#f8fafc; font-weight:600; color:#334155; }
  tr:last-child td { border-bottom:none; }
  .empty { color:var(--muted); text-align:center; padding:18px; }
  .badge { display:inline-block; padding:3px 9px; border-radius:999px; font-size:12px; font-weight:600; white-space:nowrap; }
  .badge-red { background:#fee2e2; color:#b91c1c; }
  .badge-yellow { background:#fef3c7; color:#b45309; }
  .badge-green { background:#dcfce7; color:#15803d; }
  .badge-gray { background:#e2e8f0; color:#475569; }
  code { background:#f1f5f9; padding:2px 6px; border-radius:4px; font-family:Consolas,monospace; font-size:12.5px; word-break:break-all; }
  details { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 18px; margin-top:20px; }
  summary { cursor:pointer; font-weight:600; color:var(--primary); }
  pre { background:#0f172a; color:#e2e8f0; padding:16px; border-radius:8px; overflow-x:auto; font-size:12px; max-height:520px; }
  .muted { color:var(--muted); }
  @media print { body { background:#fff; padding:0; } .header { -webkit-print-color-adjust:exact; print-color-adjust:exact; } details { display:none; } }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>Windows Server 帳號相依性與變更風險報告</h1>
      <div class="meta">主機名稱：<strong>$hostName</strong> ｜ 目標帳號：<strong>$targetAcc</strong> ｜ 作業系統：$(Escape-Html $sys.OSCaption) ｜ 掃描時間：$scanTime</div>
    </div>
    <div>$riskBadge</div>
  </div>

  <div class="kpi-grid">
    <div class="kpi $(if($sys.OtherEnabledAdminCount -eq 0){'warn'})"><div class="label">啟用中管理者 / 總數</div><div class="val">$adminEnabledCount / $adminTotalCount</div></div>
    <div class="kpi $(if($targetPwdAgeWarn){'warn'})"><div class="label">目標帳號密碼已用</div><div class="val">$targetPwdAge</div></div>
    <div class="kpi $(if($svcCount -gt 0){'warn'})"><div class="label">相依 Windows 服務</div><div class="val">$svcCount</div></div>
    <div class="kpi $(if($iisCount -gt 0){'warn'})"><div class="label">相依 IIS 站台/集區</div><div class="val">$iisCount</div></div>
    <div class="kpi $(if($taskCount -gt 0){'warn'})"><div class="label">相依工作排程</div><div class="val">$taskCount</div></div>
    <div class="kpi $(if($sqlInstCount -gt 0){'warn'})"><div class="label">偵測 MSSQL 執行個體</div><div class="val">$sqlInstCount</div></div>
    <div class="kpi $(if($extIpCount -gt 0){'warn'})"><div class="label">外部登入來源 IP (4624)</div><div class="val">$extIpCount</div></div>
    <div class="kpi"><div class="label">設定檔/腳本參照數</div><div class="val">$cfgCount</div></div>
  </div>

  $baselineHtml

  $aiSectionHtml

  <details>
    <summary>點此展開：本機唯讀盤點完整脫敏 JSON 明細 (ISO 27001 稽核佐證原始資料)</summary>
    <pre>$rawPrettyJson</pre>
  </details>
</div>
</body>
</html>
"@
}

#endregion

#region 主程式流程

Write-Host "================================================================" -ForegroundColor Cyan
Write-Host " Windows Server 帳號相依性盤點 & Gemini AI 風險分析工具 (唯讀) " -ForegroundColor Cyan
Write-Host " 目標主機: $env:COMPUTERNAME | 盤點帳號: $TargetAccount | 回溯登入: $Days 天" -ForegroundColor Cyan
Write-Host "================================================================" -ForegroundColor Cyan

if (-not (Test-IsAdmin)) {
    Write-Warn "偵測到目前「不是」以系統管理員身分 (Run as Administrator) 執行！"
    Write-Warn "部分敏感項目（如 IIS applicationHost.config、Security Event Log 4624、部分排程）可能無法完整讀取。"
}

# 1~8 階段本機唯讀掃描
$sysInfo  = Get-SystemAndAccountInfo -Target $TargetAccount
$svcInfo  = Get-ServiceDependencies -Target $TargetAccount
$iisInfo  = Get-IisDependencies -Target $TargetAccount
$taskInfo = Get-ScheduledTaskDependencies -Target $TargetAccount
$comInfo  = Get-ComPlusAndLogonDependencies -Target $TargetAccount
$sqlInfo  = Get-SqlServerDependencies -Target $TargetAccount -AllSqlServices $svcInfo.AllSqlServices
$evInfo   = Get-ExternalLogonHistory -Target $TargetAccount -LookbackDays $Days
$pitInfo  = Get-DisableAccountPitfalls -Target $TargetAccount
$cfgInfo  = Get-ConfigAndScriptReferences -Target $TargetAccount -IisPaths $iisInfo.SitePhysicalPaths -TaskScripts $taskInfo.ReferencedScripts -ExtraPaths $ScanPaths

$auditReport = [ordered]@{
    SystemInfo             = $sysInfo
    Services               = $svcInfo
    IIS                    = $iisInfo
    ScheduledTasks         = $taskInfo
    ComPlusAndLogon        = $comInfo
    SqlServer              = $sqlInfo
    EventLog4624           = $evInfo
    DisableAccountPitfalls = $pitInfo
    ConfigScriptReferences = $cfgInfo
}

# 顯示本機快速摘要
$ppSum = $sysInfo.PasswordPolicy
$ageDisplay = if ($sysInfo.TargetAccountDetail -and $null -ne $sysInfo.TargetAccountDetail.PasswordAgeDays) { "已用 $($sysInfo.TargetAccountDetail.PasswordAgeDays) 天, " } else { "" }
$targetPwdSetStr = if ($sysInfo.TargetAccountDetail) { "$($sysInfo.TargetAccountDetail.PasswordLastSet) (${ageDisplay}永不過期=$($sysInfo.TargetAccountDetail.PasswordNeverExpires))" } else { "非本機帳號或找不到" }
$complexDisplay = if ($null -eq $ppSum.PasswordComplexity) { "需管理員權限" } elseif ($ppSum.PasswordComplexity) { "已啟用" } else { "未啟用" }
$maxAgeDisplay = if ($null -eq $ppSum.MaximumPasswordAgeDays) { "未知" } elseif ($ppSum.MaximumPasswordAgeDays -le 0) { "無限制" } else { "$($ppSum.MaximumPasswordAgeDays)天" }
Write-Host ""
Write-Host "---------------- 帳號與密碼原則基準摘要 ----------------" -ForegroundColor White
Write-Host "  Administrators 群組人數 : 共 $($sysInfo.AdminTotalCount) 位 (啟用 $($sysInfo.AdminEnabledCount) 位 / 備援啟用 $($sysInfo.OtherEnabledAdminCount) 位)"
Write-Host "  目標帳號密碼上次更換    : $targetPwdSetStr"
Write-Host "  系統密碼原則            : 最短長度=$($ppSum.MinimumPasswordLength) | 複雜度=$complexDisplay | 最長期限=$maxAgeDisplay | 歷程=$($ppSum.PasswordHistoryCount)次 | 鎖定閾值=$($ppSum.LockoutThreshold)次"
Write-Host "------------------- 相依性快速盤點摘要 -----------------" -ForegroundColor White
Write-Host "  相依 Windows 服務       : $(@($svcInfo.MatchedServices).Count) 個"
Write-Host "  偵測 MSSQL 執行個體     : $(@($sqlInfo.InstancesAudited).Count) 個"
Write-Host "  相依 IIS 集區/站台設定  : $(@($iisInfo.AppPoolsUsingTarget).Count + @($iisInfo.VirtualDirsUsingTarget).Count + @($iisInfo.AnonAuthUsingTarget).Count + @($iisInfo.SharedConfigUsingTarget).Count) 項"
Write-Host "  相依工作排程            : $(@($taskInfo.MatchedTasks).Count) 個"
Write-Host "  相依 COM+ 元件          : $(@($comInfo.ComPlusApps).Count) 個"
Write-Host "  近 $Days 天外部來源 IP  : $(@($evInfo.ExternalIPs).Count) 個 ($(($evInfo.ExternalIPs) -join ', '))"
Write-Host "  設定檔/腳本關鍵字命中   : $(@($cfgInfo).Count) 處"
Write-Host "--------------------------------------------------------" -ForegroundColor White

# 決定是否呼叫 Gemini API
$aiResult = $null
if (-not $Offline) {
    $effectiveKey = $GeminiApiKey
    if ([string]::IsNullOrWhiteSpace($effectiveKey) -and -not [string]::IsNullOrWhiteSpace($env:GEMINI_API_KEY)) {
        $effectiveKey = $env:GEMINI_API_KEY
    }
    if ([string]::IsNullOrWhiteSpace($effectiveKey)) {
        Write-Host ""
        Write-Host "是否要立即呼叫 Gemini AI 產出中文風險評估與變更 SOP？" -ForegroundColor Yellow
        $secKey = Read-Host "請貼上 Gemini API Key (輸入隱藏，直接按 Enter 則跳過 AI 產出純本機報告)" -AsSecureString
        if ($secKey.Length -gt 0) {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secKey)
            try { $effectiveKey = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveKey)) {
        $aiResult = Invoke-GeminiAnalysis -AuditData $auditReport -ApiKey $effectiveKey.Trim() -Model $GeminiModel
    } else {
        Write-Step "已略過 AI 分析，產出純本機盤點報告。"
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
