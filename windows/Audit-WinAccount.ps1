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
                $isSystemNoise = ($t.TaskName -match '^(User_Feed_Synchronization-|Optimize Start Menu Cache Files-)')
                if ($userMatch -or $pathMatch) {
                    $matchedTasks += [ordered]@{
                        TaskName          = $t.TaskName
                        TaskPath          = $t.TaskPath
                        State             = "$($t.State)"
                        RunAsUser         = $userId
                        LogonType         = $logonType
                        StoresPassword    = ($logonType -eq "Password")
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
    $cfg   = @($AuditData.ConfigScriptReferences)
    $target = $sys.TargetAccount

    # --- 彙整「更換密碼」必改項目 ---
    $pwdActionItems = @()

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
    }
    foreach ($cf in $cfg) {
        $pwdActionItems += [ordered]@{
            Category = "設定檔/腳本參照 (需人工複核)"
            Item     = "$($cf.FilePath) (第 $($cf.LineNumber) 行)"
            Detail   = $cf.SanitizedSnippet
            Timing   = "若該檔案內含硬編碼密碼，程式執行時將連線失敗"
            Action   = "請打開檔案確認是否寫死密碼；若僅為註解或顯示名稱則無須修改"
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

    if (@($ev.ExternalIPs).Count -gt 0) {
        $disableNotes += [ordered]@{
            Level    = "留意通知"
            Category = "外部來源連線"
            Item     = "近 $($ev.LookbackDays) 天共有 $(@($ev.ExternalIPs).Count) 個外部 IP 以 $target 登入（$($ev.ExternalIPs -join ', ')）"
            Action   = "請確認下方登入紀錄表：若皆為 IT 工程師電腦（RDP/檔案共用），改密碼或換帳號後通知改用新帳密即可；若有監控/備份主機則須同步修改。"
        }
    }

    return [ordered]@{
        PasswordActionItems = $pwdActionItems
        CanChangePwdSafely  = ($pwdActionItems.Count -eq 0)
        DisableAccountNotes = $disableNotes
        HasDisableBlocker   = (@($disableNotes | Where-Object { $_.Level -in @("阻擋停用", "必改項目") }).Count -gt 0)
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
    $cfg     = @($AuditData.ConfigScriptReferences)
    $verdict = Get-LocalVerdictSummary -AuditData $AuditData

    $hostName  = Escape-Html $sys.Hostname
    $targetAcc = Escape-Html $sys.TargetAccount
    $scanTime  = Escape-Html $sys.ScanTime
    $pwdItems  = @($verdict.PasswordActionItems)
    $disNotes  = @($verdict.DisableAccountNotes)

    # 右上角方正狀態印章（沉穩稽核風）
    $stampHtml = if ($verdict.CanChangePwdSafely) {
        "<div class='stamp stamp-ok'><div class='stamp-title'>密碼變更評估</div><div class='stamp-val'>可直接單獨更換</div></div>"
    } else {
        "<div class='stamp stamp-warn'><div class='stamp-title'>密碼變更評估</div><div class='stamp-val'>須同步修改 $($pwdItems.Count) 項</div></div>"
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
    $disHeadText = if ($sys.OtherEnabledAdminCount -eq 0) {
        "二、停用【$targetAcc】並更換新管理者：目前不可停用（尚無其他啟用中的備援管理者帳號）"
    } elseif ($verdict.HasDisableBlocker) {
        "二、停用【$targetAcc】並更換新管理者：停用前須先完成移轉項目"
    } else {
        "二、停用【$targetAcc】並更換新管理者：已具備 $($sys.OtherEnabledAdminCount) 位備援管理者，停用前請完成下方確認項目"
    }
    $disVerdictBox = @"
    <div class="verdict $disBoxClass">
      <div class="verdict-head">$disHeadText</div>
      <p>相較於單純換密碼，停用帳號還須確認「新管理者是否可正常登入系統與資料庫」、「SQL 排程與資料庫擁有者是否已移轉」及「外部來源主機是否改用新帳號」，請依「第 2 節：停用帳號檢核清單」逐項核對。</p>
    </div>
"@

    # --- 第 1 節：更換密碼逐項檢核總表（7 大類每一類都明確寫「不影響（無須修改）」或「須同步修改」）---
    $svcSqlSummary = if (@($svc.AllSqlServices).Count -gt 0) {
        $acctList = (@($svc.AllSqlServices | Select-Object -ExpandProperty StartName -Unique) -join "、")
        "偵測到 $(@($svc.AllSqlServices).Count) 個 SQL 服務，啟動帳號皆為 $acctList"
    } else { "本機未安裝 MSSQL 服務" }
    $sqlMatchedCount = @($svc.MatchedServices | Where-Object { $_.IsSqlServer }).Count
    $nonSqlSvcCount  = @($svc.MatchedServices | Where-Object { -not $_.IsSqlServer }).Count

    $iisMatchedCount = @($iis.AppPoolsUsingTarget).Count + @($iis.VirtualDirsUsingTarget).Count + @($iis.AnonAuthUsingTarget).Count + @($iis.SharedConfigUsingTarget).Count
    $iisDetail = if (-not $iis.IisInstalled) {
        "本機未安裝 IIS"
    } elseif ($iisMatchedCount -eq 0) {
        $pathNote = if (@($iis.SitePhysicalPaths).Count -gt 0) { "（已檢查站台路徑：$($iis.SitePhysicalPaths -join '、')）" } else { "" }
        "已安裝 IIS，所有應用程式集區、實體路徑連線身分、匿名驗證與共用組態均未綁定 $targetAcc$pathNote"
    } else { "偵測到 $iisMatchedCount 項 IIS 設定綁定 $targetAcc" }

    $realPwdTasks  = @($task.MatchedTasks | Where-Object { $_.StoresPassword -and (-not $_.IsSystemNoise) })
    $noiseTasks    = @($task.MatchedTasks | Where-Object { $_.IsSystemNoise -or (-not $_.StoresPassword) })
    $taskDetail = if ($realPwdTasks.Count -gt 0) {
        "發現 $($realPwdTasks.Count) 個已儲存密碼的排程工作需同步更新"
    } elseif ($noiseTasks.Count -gt 0) {
        $nNames = ($noiseTasks | ForEach-Object { "$($_.TaskName) [LogonType=$($_.LogonType)]" }) -join "；"
        "僅發現 $($noiseTasks.Count) 個不儲存密碼或 Windows 內建互動排程：$nNames（不影響改密碼）"
    } else { "無任何排程工作使用 $targetAcc" }

    $comCount = @($com.ComPlusApps).Count + $(if ($com.AutoAdminLogon -and $com.AutoAdminLogon.AutoAdminLogon -eq "1" -and $com.AutoAdminLogon.UsesTarget) { 1 } else { 0 }) + @($com.CredentialManager).Count
    $comDetail = if ($comCount -eq 0) { "COM+ 元件、Winlogon 自動登入與認證管理員均未綁定 $targetAcc" } else { "偵測到 $comCount 項設定需同步更新" }

    $sqlCredCount = 0
    foreach ($inst in @($sql.InstancesAudited)) { $sqlCredCount += @($inst.CredentialsMatch).Count }

    $checkMatrix = @(
        [ordered]@{ Cat="Windows 服務（非 SQL）"; Affected=($nonSqlSvcCount -gt 0); Status=$(if($nonSqlSvcCount -gt 0){"須同步修改 ($nonSqlSvcCount 項)"}else{"不影響（無須修改）"}); Detail=$(if($nonSqlSvcCount -gt 0){"發現 $nonSqlSvcCount 個服務以 $targetAcc 啟動"}else{"無任何服務以 $targetAcc 啟動"}) },
        [ordered]@{ Cat="MSSQL 資料庫服務與認證"; Affected=(($sqlMatchedCount + $sqlCredCount) -gt 0); Status=$(if(($sqlMatchedCount + $sqlCredCount) -gt 0){"須同步修改"}else{"不影響（無須修改）"}); Detail=$svcSqlSummary },
        [ordered]@{ Cat="IIS 站台與應用程式集區"; Affected=($iisMatchedCount -gt 0); Status=$(if($iisMatchedCount -gt 0){"須同步修改 ($iisMatchedCount 項)"}else{"不影響（無須修改）"}); Detail=$iisDetail },
        [ordered]@{ Cat="工作排程器 (Task Scheduler)"; Affected=($realPwdTasks.Count -gt 0); Status=$(if($realPwdTasks.Count -gt 0){"須同步修改 ($($realPwdTasks.Count) 項)"}else{"不影響（無須修改）"}); Detail=$taskDetail },
        [ordered]@{ Cat="COM+ / 自動登入 / 認證管理員"; Affected=($comCount -gt 0); Status=$(if($comCount -gt 0){"須同步修改 ($comCount 項)"}else{"不影響（無須修改）"}); Detail=$comDetail },
        [ordered]@{ Cat="設定檔與腳本硬編碼掃描"; Affected=($cfg.Count -gt 0); Status=$(if($cfg.Count -gt 0){"需人工確認 ($($cfg.Count) 處)"}else{"不影響（無須修改）"}); Detail=$(if($cfg.Count -gt 0){"於設定檔或腳本中偵測到 $($cfg.Count) 處提及 $targetAcc，請檢視下方明細"}else{"於已掃描之 IIS 目錄與排程腳本中未發現 $targetAcc 硬編碼"}) }
    )

    $matrixRowsHtml = ""
    foreach ($m in $checkMatrix) {
        $stClass = if ($m.Affected) { "status-danger" } else { "status-ok" }
        $matrixRowsHtml += "<tr><td><strong>$(Escape-Html $m.Cat)</strong></td><td><span class='$stClass'>$(Escape-Html $m.Status)</span></td><td>$(Escape-Html $m.Detail)</td></tr>"
    }

    $pwdActionTableHtml = ""
    if ($pwdItems.Count -gt 0) {
        $rows = ""
        foreach ($pi in $pwdItems) {
            $rows += "<tr><td><strong>$(Escape-Html $pi.Category)</strong></td><td><code>$(Escape-Html $pi.Item)</code><div class='subtext'>$(Escape-Html $pi.Detail)</div></td><td>$(Escape-Html $pi.Timing)</td><td>$(Escape-Html $pi.Action)</td></tr>"
        }
        $pwdActionTableHtml = @"
        <h3>需同步修改項目明細</h3>
        <table class="data">
          <thead><tr><th style="width:150px">類別</th><th style="width:280px">影響項目與現況</th><th style="width:190px">未改時之中斷時機</th><th>建議修改處置</th></tr></thead>
          <tbody>$rows</tbody>
        </table>
"@
    }

    # --- 第 2 節：停用帳號與外部連線檢核 ---
    $disRowsHtml = ""
    foreach ($dn in $disNotes) {
        $cls = switch ($dn.Level) {
            "阻擋停用" { "status-danger" }
            "必改項目" { "status-danger" }
            "需人工確認" { "status-warn" }
            "留意移轉" { "status-warn" }
            "留意通知" { "status-warn" }
            default { "status-ok" }
        }
        $disRowsHtml += "<tr><td><span class='$cls'>$(Escape-Html $dn.Level)</span></td><td><strong>$(Escape-Html $dn.Category)</strong></td><td>$(Escape-Html $dn.Item)</td><td>$(Escape-Html $dn.Action)</td></tr>"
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

    # --- 第 3 節：管理者帳號現況與密碼原則基準 ---
    $adminRowsHtml = ""
    foreach ($am in @($sys.AdministratorsGroup)) {
        $stText = if ($am.Enabled -eq $true) { "<span class='status-ok'>啟用中</span>" } else { "<span class='status-muted'>已停用</span>" }
        $ageStr = if ($null -ne $am.PasswordAgeDays) {
            $ageCls = if ($am.PasswordAgeDays -gt 90) { "status-danger" } elseif ($am.PasswordAgeDays -gt 60) { "status-warn" } else { "status-ok" }
            "<span class='$ageCls'>$($am.PasswordAgeDays) 天前</span>"
        } else { "-" }
        $neverExpStr = if ($am.PasswordNeverExpires -eq $true) { "<span class='status-danger'>是（建議關閉）</span>" } elseif ($am.PasswordNeverExpires -eq $false) { "否" } else { "-" }
        $tags = @()
        if ($am.IsTarget) { $tags += "本次目標" }
        if ($am.IsBuiltInAdmin) { $tags += "內建 SID-500" }
        $tagNote = if ($tags.Count -gt 0) { "<div class='subtext'>$($tags -join ' / ')</div>" } else { "" }
        $adminRowsHtml += "<tr><td><strong>$(Escape-Html $am.Name)</strong>$tagNote</td><td>$(Escape-Html $am.PrincipalSource)</td><td>$stText</td><td>$(Escape-Html $am.PasswordLastSet)</td><td>$ageStr</td><td>$neverExpStr</td><td>$(Escape-Html $am.LastLogon)</td></tr>"
    }

    $pp = $sys.PasswordPolicy
    $fmtVal = { param($v, $suffix) if ($null -eq $v) { "未讀取" } else { "$v$suffix" } }
    $polChecks = @(
        [ordered]@{ Name="密碼最短長度"; Val=(& $fmtVal $pp.MinimumPasswordLength ' 碼'); Ref="建議 >= 8~12 碼"; Ok=($null -ne $pp.MinimumPasswordLength -and $pp.MinimumPasswordLength -ge 8) },
        [ordered]@{ Name="密碼複雜度要求"; Val=$(if($null -eq $pp.PasswordComplexity){"未讀取"}elseif($pp.PasswordComplexity){"已啟用"}else{"未啟用"}); Ref="建議啟用"; Ok=($pp.PasswordComplexity -eq $true) },
        [ordered]@{ Name="密碼最長使用期限"; Val=$(if($null -eq $pp.MaximumPasswordAgeDays){"未讀取"}elseif($pp.MaximumPasswordAgeDays -le 0){"無限制"}else{"$($pp.MaximumPasswordAgeDays) 天"}); Ref="ISO 27001 常見 <= 90 天"; Ok=($null -ne $pp.MaximumPasswordAgeDays -and $pp.MaximumPasswordAgeDays -gt 0 -and $pp.MaximumPasswordAgeDays -le 90) },
        [ordered]@{ Name="密碼歷程記錄"; Val=(& $fmtVal $pp.PasswordHistoryCount ' 次'); Ref="建議 >= 3~5 次避免重複舊密碼"; Ok=($null -ne $pp.PasswordHistoryCount -and $pp.PasswordHistoryCount -ge 3) },
        [ordered]@{ Name="帳戶鎖定閾值"; Val=$(if($null -eq $pp.LockoutThreshold){"未讀取"}elseif($pp.LockoutThreshold -eq 0){"未啟用 (0)"}else{"錯誤 $($pp.LockoutThreshold) 次鎖定"}); Ref="建議 5 次（避免過鬆或未設）"; Ok=($null -ne $pp.LockoutThreshold -and $pp.LockoutThreshold -gt 0 -and $pp.LockoutThreshold -le 5) },
        [ordered]@{ Name="鎖定期間 / 觀察重設"; Val="$(& $fmtVal $pp.LockoutDurationMin ' 分') / $(& $fmtVal $pp.LockoutResetMin ' 分')"; Ref="建議 >= 15 分鐘"; Ok=($null -ne $pp.LockoutDurationMin -and $pp.LockoutDurationMin -ge 15) }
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
            $sopList += "變更完成後，立即以新密碼測試本機或 RDP 遠端桌面登入，並通知近 30 天曾連線的 IT 人員更新憑證。"
            $sopList += "若欲進一步停用 $targetAcc：先以備援管理者（或新建專屬管理者帳號）實測登入系統與確認 MSSQL 管理權限，確認一切正常後再停用 $targetAcc。"
            $sopList += "順手檢視上方標示「建議檢視調整」的本機密碼原則（如密碼歷程記錄、鎖定閾值與鎖定時間），並將本報告列印 PDF 留存為 ISO 27001 變更佐證。"
        } else {
            $sopList += "先排定維護時段並完成系統快照／備份。"
            $sopList += "變更 $targetAcc 密碼後，依第 1 節「需同步修改項目明細」逐一更新相關服務、IIS 集區、排程或設定檔密碼。"
            $sopList += "逐一重啟受影響服務／回收 IIS 集區，驗證所有網站、資料庫與排程皆正常運作。"
            $sopList += "將本報告與驗證結果留存為 ISO 27001 變更管理佐證。"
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
  .meta-table td.k { background:#f6f8fa; color:#374151; font-weight:600; width:14%; white-space:nowrap; }
  .meta-table td.v { width:36%; color:#111827; }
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
  details { border:1px solid #d0d7de; padding:10px 14px; margin-top:22px; background:#fafbfc; }
  summary { cursor:pointer; font-weight:600; color:#374151; font-size:13px; }
  pre { background:#111827; color:#e5e7eb; padding:14px; overflow-x:auto; font-size:12px; max-height:460px; margin-top:10px; }
  .footer { margin-top:24px; padding-top:10px; border-top:1px solid #e5e7eb; font-size:12px; color:#6b7280; display:flex; justify-content:space-between; }
  @media print { body { background:#fff; padding:0; } .sheet { border:none; padding:0; max-width:none; } details { display:none; } }
</style>
</head>
<body>
<div class="sheet">
  <div class="doc-header">
    <div>
      <h1>Windows Server 帳號變更衝擊評估報告</h1>
      <div class="doc-sub">ISO 27001 密碼定期更換與特權帳號異動前置檢核表（唯讀盤點）</div>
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
      <td class="k">管理者人數</td><td class="v">共 $($sys.AdminTotalCount) 位（啟用中 $($sys.AdminEnabledCount) 位 / 備援啟用 $($sys.OtherEnabledAdminCount) 位）</td>
      <td class="k">上次開機時間</td><td class="v">$(Escape-Html $sys.LastBootUpTime)</td>
    </tr>
  </table>

  $pwdVerdictBox
  $disVerdictBox

  <h2>1. 更換【$targetAcc】密碼：各項服務影響檢核結果</h2>
  <table class="data">
    <thead><tr><th style="width:210px">檢查類別</th><th style="width:165px">評估結論</th><th>實際盤點說明</th></tr></thead>
    <tbody>$matrixRowsHtml</tbody>
  </table>
  $pwdActionTableHtml

  <h2>2. 停用【$targetAcc】並更換新管理者帳號：必查項目與外部連線紀錄</h2>
  <table class="data">
    <thead><tr><th style="width:125px">處理層級</th><th style="width:140px">檢查類別</th><th style="width:270px">目前現況</th><th>停用前建議處置</th></tr></thead>
    <tbody>$disRowsHtml</tbody>
  </table>

  <h3>近 $($ev.LookbackDays) 天外部來源登入紀錄（Windows Security Event ID 4624）</h3>
  <table class="data">
    <thead><tr><th style="width:145px">來源 IP</th><th style="width:160px">來源主機名</th><th>登入類型</th><th style="width:80px">次數</th><th style="width:160px">最後登入時間</th></tr></thead>
    <tbody>$evRowsHtml</tbody>
  </table>

  <h2>3. 管理者帳號現況與系統密碼原則（ISO 27001 合規基準）</h2>
  <h3>Administrators 群組成員與密碼使用天數</h3>
  <table class="data">
    <thead><tr><th>管理者帳號</th><th style="width:75px">來源</th><th style="width:80px">狀態</th><th style="width:155px">密碼上次更換時間</th><th style="width:105px">已使用天數</th><th style="width:125px">密碼永不過期</th><th style="width:155px">上次登入時間</th></tr></thead>
    <tbody>$adminRowsHtml</tbody>
  </table>

  <h3>系統密碼原則與帳戶鎖定原則（來源：<code>$(Escape-Html $pp.Source)</code>）</h3>
  <table class="data">
    <thead><tr><th style="width:180px">原則項目</th><th style="width:170px">目前設定值</th><th style="width:125px">檢核結果</th><th>ISO 27001 實務參考基準</th></tr></thead>
    <tbody>$polRowsHtml</tbody>
  </table>

  <h2>4. 建議變更作業步驟（SOP）</h2>
  <ol class="sop">$sopLiHtml</ol>
  $extraNotesHtml

  <details>
    <summary>展開原始唯讀盤點 JSON 佐證資料（已自動脫敏，供稽核留存）</summary>
    <pre>$rawPrettyJson</pre>
  </details>

  <div class="footer">
    <span>作業模式：純唯讀盤點（未異動任何主機設定）</span>
    <span>產出主機：$hostName ｜ 執行者：$(Escape-Html $sys.ExecutedBy)</span>
  </div>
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
