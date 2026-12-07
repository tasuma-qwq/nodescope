param(
    [Parameter(Mandatory = $true)]
    [string]$IP,

    [string[]]$BlockedCidrs = @(),

    [switch]$Json
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = "Continue"

$UnsupportedClaudeRegions = @("CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU")

$NonPublicCidrs = @(
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4"
)

$TzAliases = @{
    "Asia/Calcutta"         = "Asia/Kolkata"
    "Asia/Saigon"           = "Asia/Ho_Chi_Minh"
    "Asia/Katmandu"         = "Asia/Kathmandu"
    "Asia/Rangoon"          = "Asia/Yangon"
    "Asia/Ulan_Bator"       = "Asia/Ulaanbaatar"
    "Asia/Chongqing"        = "Asia/Shanghai"
    "Asia/Chungking"        = "Asia/Shanghai"
    "Asia/Harbin"           = "Asia/Shanghai"
    "Asia/Urumqi"           = "Asia/Shanghai"
    "PRC"                   = "Asia/Shanghai"
    "Asia/Macao"            = "Asia/Macau"
    "Asia/Tel_Aviv"         = "Asia/Jerusalem"
    "Hongkong"              = "Asia/Hong_Kong"
    "Singapore"             = "Asia/Singapore"
    "ROC"                   = "Asia/Taipei"
    "Japan"                 = "Asia/Tokyo"
    "ROK"                   = "Asia/Seoul"
    "Europe/Kiev"           = "Europe/Kyiv"
    "Europe/Uzhgorod"       = "Europe/Kyiv"
    "Europe/Zaporozhye"     = "Europe/Kyiv"
    "US/Eastern"            = "America/New_York"
    "America/Indianapolis"  = "America/Indiana/Indianapolis"
    "America/Louisville"    = "America/Kentucky/Louisville"
    "US/Central"            = "America/Chicago"
    "US/Mountain"           = "America/Denver"
    "US/Arizona"            = "America/Phoenix"
    "US/Pacific"            = "America/Los_Angeles"
    "US/Alaska"             = "America/Anchorage"
    "US/Hawaii"             = "Pacific/Honolulu"
    "Canada/Eastern"        = "America/Toronto"
    "Canada/Central"        = "America/Winnipeg"
    "Canada/Mountain"       = "America/Edmonton"
    "Canada/Pacific"        = "America/Vancouver"
    "Canada/Atlantic"       = "America/Halifax"
    "Canada/Newfoundland"   = "America/St_Johns"
    "Australia/ACT"         = "Australia/Sydney"
    "Australia/NSW"         = "Australia/Sydney"
    "Australia/Victoria"    = "Australia/Melbourne"
    "Australia/Queensland"  = "Australia/Brisbane"
    "Australia/South"       = "Australia/Adelaide"
    "Australia/West"        = "Australia/Perth"
    "Australia/North"       = "Australia/Darwin"
    "Australia/Tasmania"    = "Australia/Hobart"
    "Etc/UTC"               = "UTC"
    "Etc/GMT"               = "UTC"
    "Etc/GMT+0"             = "UTC"
    "Etc/GMT-0"             = "UTC"
    "GMT"                   = "UTC"
    "GMT0"                  = "UTC"
}

$CommonTzOffsets = @{
    "UTC"                            = 0.0
    "Europe/London"                  = 0.0
    "Europe/Dublin"                  = 0.0
    "Europe/Lisbon"                  = 0.0
    "Europe/Paris"                   = 1.0
    "Europe/Berlin"                  = 1.0
    "Europe/Amsterdam"               = 1.0
    "Europe/Zurich"                  = 1.0
    "Europe/Madrid"                  = 1.0
    "Europe/Rome"                    = 1.0
    "Europe/Stockholm"               = 1.0
    "Europe/Warsaw"                  = 1.0
    "Europe/Vienna"                  = 1.0
    "Europe/Prague"                  = 1.0
    "Europe/Brussels"                = 1.0
    "Europe/Helsinki"                = 2.0
    "Europe/Athens"                  = 2.0
    "Europe/Bucharest"               = 2.0
    "Europe/Kyiv"                    = 2.0
    "Asia/Jerusalem"                 = 2.0
    "Europe/Istanbul"                = 3.0
    "Europe/Moscow"                  = 3.0
    "Asia/Riyadh"                    = 3.0
    "Asia/Dubai"                     = 4.0
    "Asia/Tashkent"                  = 5.0
    "Asia/Almaty"                    = 5.0
    "Asia/Karachi"                   = 5.0
    "Asia/Kolkata"                   = 5.5
    "Asia/Colombo"                   = 5.5
    "Asia/Kathmandu"                 = 5.75
    "Asia/Dhaka"                     = 6.0
    "Asia/Yangon"                    = 6.5
    "Asia/Bangkok"                   = 7.0
    "Asia/Ho_Chi_Minh"               = 7.0
    "Asia/Jakarta"                   = 7.0
    "Asia/Singapore"                 = 8.0
    "Asia/Kuala_Lumpur"              = 8.0
    "Asia/Manila"                    = 8.0
    "Asia/Taipei"                    = 8.0
    "Asia/Hong_Kong"                 = 8.0
    "Asia/Shanghai"                  = 8.0
    "Asia/Macau"                     = 8.0
    "Asia/Tokyo"                     = 9.0
    "Asia/Seoul"                     = 9.0
    "Australia/Perth"                = 8.0
    "Australia/Adelaide"             = 9.5
    "Australia/Darwin"               = 9.5
    "Australia/Sydney"               = 10.0
    "Australia/Melbourne"            = 10.0
    "Australia/Brisbane"             = 10.0
    "Australia/Hobart"               = 10.0
    "Asia/Vladivostok"               = 10.0
    "Pacific/Auckland"               = 12.0
    "America/St_Johns"               = -3.5
    "America/Halifax"                = -4.0
    "America/Toronto"                = -5.0
    "America/New_York"               = -5.0
    "America/Detroit"                = -5.0
    "America/Indiana/Indianapolis"   = -5.0
    "America/Kentucky/Louisville"    = -5.0
    "America/Kentucky/Monticello"    = -5.0
    "America/Chicago"                = -6.0
    "America/Mexico_City"            = -6.0
    "America/Winnipeg"               = -6.0
    "America/Denver"                 = -7.0
    "America/Phoenix"                = -7.0
    "America/Edmonton"               = -7.0
    "America/Boise"                  = -7.0
    "America/Los_Angeles"            = -8.0
    "America/Vancouver"              = -8.0
    "America/Anchorage"              = -9.0
    "Pacific/Honolulu"               = -10.0
    "America/Sao_Paulo"              = -3.0
    "America/Argentina/Buenos_Aires" = -3.0
}

function Write-Section([string]$Title) {
    if ($Json) { return }
    Write-Host ""
    Write-Host ("=" * 68) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 68) -ForegroundColor Cyan
}

function Write-Line([string]$Text, [string]$Color = "Gray") {
    if ($Json) { return }
    Write-Host $Text -ForegroundColor $Color
}

function Add-UniqueItem([System.Collections.Generic.List[string]]$List, [string]$Message) {
    if ($Message -and -not $List.Contains($Message)) {
        $List.Add($Message)
    }
}

function Test-IpInCidr([System.Net.IPAddress]$Address, [string]$Cidr) {
    $parts = $Cidr.Trim().Split('/')
    if ($parts.Count -ne 2) { return $false }
    $netIp = $null
    if (-not [System.Net.IPAddress]::TryParse($parts[0], [ref]$netIp)) { return $false }
    if ($netIp.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 0 -or $prefix -gt 32) { return $false }
    $addrBytes = $Address.GetAddressBytes()
    $netBytes = $netIp.GetAddressBytes()
    [Array]::Reverse($addrBytes)
    [Array]::Reverse($netBytes)
    $addrVal = [BitConverter]::ToUInt32($addrBytes, 0)
    $netVal = [BitConverter]::ToUInt32($netBytes, 0)
    $maxU32 = [uint64][uint32]::MaxValue
    $mask = if ($prefix -eq 0) { [uint32]0 } else { [uint32](($maxU32 -shl (32 - $prefix)) -band $maxU32) }
    return (($addrVal -band $mask) -eq ($netVal -band $mask))
}

function Test-PublicIPv4([string]$RawIp, [ref]$OutParsed) {
    $clean = ""
    if ($null -ne $RawIp) { $clean = $RawIp.Trim() }
    $dottedQuadRe = '^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$'
    if ($clean -notmatch $dottedQuadRe) {
        return $false
    }
    $addr = $null
    if (-not [System.Net.IPAddress]::TryParse($clean, [ref]$addr)) {
        return $false
    }
    if ($addr.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $false
    }
    foreach ($reservedCidr in $NonPublicCidrs) {
        if (Test-IpInCidr -Address $addr -Cidr $reservedCidr) {
            return $false
        }
    }
    $OutParsed.Value = $addr
    return $true
}

function Resolve-CanonicalTz([string]$TzName) {
    $clean = ""
    if ($null -ne $TzName) { $clean = $TzName.Trim() }
    if (-not $clean) { return "" }
    if ($TzAliases.ContainsKey($clean)) {
        return $TzAliases[$clean]
    }
    return $clean
}

function Get-StandardTzOffsetHours([string]$TzName) {
    $canon = Resolve-CanonicalTz $TzName
    if (-not $canon) { return $null }
    if ($CommonTzOffsets.ContainsKey($canon)) {
        return [double]$CommonTzOffsets[$canon]
    }
    try {
        $tzi = [System.TimeZoneInfo]::FindSystemTimeZoneById($canon)
        if ($tzi) {
            return [math]::Round($tzi.BaseUtcOffset.TotalHours, 2)
        }
    } catch {
    }
    return $null
}

function Get-RdapEntityNames($EntityList) {
    $names = New-Object System.Collections.Generic.List[string]
    if (-not $EntityList) { return $names }
    foreach ($ent in $EntityList) {
        if (-not $ent) { continue }
        $foundFn = $false
        if ($ent.vcardArray -and $ent.vcardArray.Count -ge 2) {
            foreach ($field in $ent.vcardArray[1]) {
                if ($field -and $field.Count -ge 4 -and "$($field[0])".ToLowerInvariant() -eq "fn" -and $field[3]) {
                    $fnText = "$($field[3])".Trim()
                    if ($fnText) {
                        $foundFn = $true
                        Add-UniqueItem $names $fnText
                    }
                }
            }
        }
        if (-not $foundFn -and $ent.handle) {
            Add-UniqueItem $names ("$($ent.handle)".Trim())
        }
        if ($ent.entities) {
            foreach ($childName in (Get-RdapEntityNames $ent.entities)) {
                Add-UniqueItem $names $childName
            }
        }
    }
    return $names
}

# 1. 严格公网点分十进制 IPv4 校验（拦截内网/回环/CGNAT/Fake-IP/整数与八进制变形）
$IP = $IP.Trim()
$parsedIp = $null
if (-not (Test-PublicIPv4 -RawIp $IP -OutParsed ([ref]$parsedIp))) {
    if ($Json) {
        @{ ip = $IP; verdict = "error"; error = "请输入合法的公网点分十进制 IPv4 地址（禁止内网/回环/保留地址）" } | ConvertTo-Json -Depth 4
    } else {
        Write-Host "[错误] 请输入合法的公网点分十进制 IPv4 地址（不支持内网/回环/保留地址），当前输入：$IP" -ForegroundColor Red
    }
    exit 1
}

$octets = $IP.Split('.') | ForEach-Object { [int]$_ }
$prefix24 = "$($octets[0]).$($octets[1]).$($octets[2])"
$hostNum = $octets[3]

$vetoReasons = New-Object System.Collections.Generic.List[string]
$warnings = New-Object System.Collections.Generic.List[string]
$observedCountries = New-Object System.Collections.Generic.List[string]
$timezones = [ordered]@{}
$neighborStats = @{ total = 0; proxy = 0; hosting = 0 }
$rdapInfo = @{ range = ""; handle = ""; name = ""; entities = ""; registration = ""; last_changed = ""; legacy_suspect = $false }
$reachableSources = 0
$hasIpApiTarget = $false
$hasValidIpApiIs = $false

Write-Section "NodeScope · Claude 候选 IP 严选自动初筛：$IP"
Write-Line ("检测时间：{0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"))

# 2. 自定义本地屏蔽网段校验（可选，无硬编码私有网段）
Write-Section "1/5 自定义屏蔽网段校验"
$matchedCidr = $null
foreach ($cidr in $BlockedCidrs) {
    if ($cidr -and (Test-IpInCidr -Address $parsedIp -Cidr $cidr)) {
        $matchedCidr = $cidr
        break
    }
}
if ($matchedCidr) {
    $msg = "命中本地自定义屏蔽网段 $matchedCidr"
    Write-Line "[一票否决] $msg" "Red"
    Add-UniqueItem $vetoReasons $msg
} else {
    Write-Line "[通过] 未命中本地自定义屏蔽网段。" "Green"
}

# 3. ipinfo.io 基础属性
Write-Section "2/5 ipinfo.io 基础属性"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ipinfo = Invoke-RestMethod -Uri "https://ipinfo.io/$IP/json" -TimeoutSec 10
    if ($ipinfo -and -not ($ipinfo.PSObject.Properties.Name -contains "error" -and $ipinfo.error)) {
        $reachableSources++
        Write-Line ("  Org/ASN  : {0}" -f $ipinfo.org)
        Write-Line ("  Location : {0}, {1}, {2}" -f $ipinfo.city, $ipinfo.region, $ipinfo.country)
        Write-Line ("  Timezone : {0}" -f $ipinfo.timezone)
        if ($ipinfo.PSObject.Properties.Name -contains "anycast" -and $ipinfo.anycast -eq $true) {
            $msg = "ipinfo.io 返回 anycast=true（必须为 false）"
            Write-Line "[一票否决] $msg" "Red"
            Add-UniqueItem $vetoReasons $msg
        }
        if ($ipinfo.PSObject.Properties.Name -contains "privacy" -and $ipinfo.privacy) {
            foreach ($flagName in @("vpn", "proxy", "tor", "hosting", "relay")) {
                if ($ipinfo.privacy.PSObject.Properties.Name -contains $flagName -and $ipinfo.privacy.$flagName -eq $true) {
                    Add-UniqueItem $vetoReasons "ipinfo.io Privacy 标红：$flagName=true"
                }
            }
        }
        if ($ipinfo.country) {
            Add-UniqueItem $observedCountries ("$($ipinfo.country)".Trim().ToUpperInvariant())
        }
        if ($ipinfo.timezone) { $timezones["ipinfo"] = "$($ipinfo.timezone)".Trim() }
        Write-Line "  [提示] 免费 JSON 不含完整 Privacy/AS Type 字段，请务必打开网页版核对 Privacy=false / Anycast=false / AS Type=ISP。" "Yellow"
    } else {
        Add-UniqueItem $warnings "ipinfo.io 返回限流或无效响应"
        Write-Line "[警告] ipinfo.io 返回限流或无效响应。" "Yellow"
    }
} catch {
    Add-UniqueItem $warnings "ipinfo.io 查询失败：$($_.Exception.Message)"
    Write-Line "[警告] ipinfo.io 查询失败：$($_.Exception.Message)" "Yellow"
}

# 4. ip-api.com 目标 + 同段/相邻段邻居连坐批量抽检
Write-Section "3/5 ip-api.com 目标及同 /24 邻居连坐抽检"
$neighborHosts = @(1, ($hostNum - 2), ($hostNum - 1), $hostNum, ($hostNum + 1), ($hostNum + 2), 254) |
    Where-Object { $_ -ge 1 -and $_ -le 254 } |
    Select-Object -Unique

$batchIps = New-Object System.Collections.Generic.List[string]
foreach ($h in $neighborHosts) {
    $batchIps.Add("$prefix24.$h")
}
if ($octets[2] -lt 255) {
    $batchIps.Add("$($octets[0]).$($octets[1]).$($octets[2] + 1).1")
}

try {
    $payload = ($batchIps | ForEach-Object { @{ query = $_ } }) | ConvertTo-Json -Compress
    $ipapiResults = Invoke-RestMethod -Uri "http://ip-api.com/batch?fields=status,message,query,countryCode,regionName,city,timezone,isp,org,as,mobile,proxy,hosting" `
        -Method POST -Body $payload -ContentType "application/json" -TimeoutSec 15

    $neighborTotal = 0
    $neighborProxy = 0
    $neighborHosting = 0

    foreach ($r in $ipapiResults) {
        if (-not $r -or $r.status -ne "success") {
            Write-Line ("  {0,-16} -> 查询失败：{1}" -f $r.query, $r.message) "Yellow"
            continue
        }
        $tag = if ($r.query -eq $IP) { "[目标]" } else { "[邻居]" }
        $color = if ($r.proxy -or $r.hosting) { "Red" } else { "Green" }
        Write-Line ("  {0} {1,-16} | proxy={2,-5} | hosting={3,-5} | {4} / {5} | {6} | {7}" -f `
            $tag, $r.query, $r.proxy, $r.hosting, $r.regionName, $r.city, $r.timezone, $r.isp) $color

        if ($r.query -eq $IP) {
            $hasIpApiTarget = $true
            if ($r.countryCode) {
                Add-UniqueItem $observedCountries ("$($r.countryCode)".Trim().ToUpperInvariant())
            }
            if ($r.timezone) { $timezones["ip-api"] = "$($r.timezone)".Trim() }
            if ($r.proxy -eq $true) { Add-UniqueItem $vetoReasons "ip-api.com 目标 IP 标红 proxy=true" }
            if ($r.hosting -eq $true) { Add-UniqueItem $vetoReasons "ip-api.com 目标 IP 标红 hosting=true（机房属性）" }
        } else {
            $neighborTotal++
            if ($r.proxy -eq $true) { $neighborProxy++ }
            if ($r.hosting -eq $true) { $neighborHosting++ }
        }
    }

    if ($hasIpApiTarget) {
        $reachableSources++
    } else {
        Add-UniqueItem $warnings "ip-api.com 未返回目标 IP 有效风控结果（可能触发 429 限流）"
    }

    $neighborStats = @{ total = $neighborTotal; proxy = $neighborProxy; hosting = $neighborHosting }

    if ($neighborTotal -gt 0) {
        Write-Line ("  邻居抽检统计：proxy=true {0}/{1}，hosting=true {2}/{1}" -f $neighborProxy, $neighborTotal, $neighborHosting)
        $threshold = [math]::Ceiling($neighborTotal / 2)
        if ($neighborTotal -ge 3 -and $neighborProxy -ge $threshold) {
            Add-UniqueItem $vetoReasons "同 /24 及相邻段邻居大面积 proxy=true（$neighborProxy/$neighborTotal），疑似商业代理池整段污染"
        } elseif ($neighborProxy -gt 0) {
            Add-UniqueItem $warnings "同段发现少量邻居 proxy=true（$neighborProxy/$neighborTotal），请提高警惕并严审 IP2Location / IPPure"
        }
        if ($neighborTotal -ge 3 -and $neighborHosting -ge $threshold) {
            Add-UniqueItem $vetoReasons "同 /24 及相邻段邻居大面积 hosting=true（$neighborHosting/$neighborTotal），疑似机房段"
        }
    } else {
        Add-UniqueItem $warnings "同 /24 邻居连坐抽检样本为空"
    }
} catch {
    Add-UniqueItem $warnings "ip-api.com 批量查询失败：$($_.Exception.Message)"
    Write-Line "[警告] ip-api.com 批量查询失败：$($_.Exception.Message)" "Yellow"
}

# 5. ipapi.is 跨库地理/归属/属性复核
Write-Section "4/5 ipapi.is 跨库归属与地理复核"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ipapis = Invoke-RestMethod -Uri "https://api.ipapi.is/?q=$IP" -TimeoutSec 12
    if ($ipapis -and -not ($ipapis.PSObject.Properties.Name -contains "error" -and $ipapis.error)) {
        $asnText = if ($ipapis.asn -is [string]) { $ipapis.asn } elseif ($ipapis.asn) { "AS$($ipapis.asn.asn) ($($ipapis.asn.org)) [type=$($ipapis.asn.type)]" } else { "-" }
        $compText = if ($ipapis.company -is [string]) { $ipapis.company } elseif ($ipapis.company) { "$($ipapis.company.name) [type=$($ipapis.company.type)]" } else { "-" }
        $cityText = if ($ipapis.location -and $ipapis.location.city) { $ipapis.location.city } else { $ipapis.city }
        $regionText = if ($ipapis.location -and $ipapis.location.state) { $ipapis.location.state } else { $ipapis.region }
        $countryText = if ($ipapis.location -and $ipapis.location.country_code) { $ipapis.location.country_code } else { $ipapis.country }
        $tzText = if ($ipapis.location -and $ipapis.location.timezone) { $ipapis.location.timezone } else { $ipapis.timezone }

        Write-Line ("  ASN      : {0}" -f $asnText)
        Write-Line ("  Company  : {0}" -f $compText)
        Write-Line ("  Location : {0}, {1}, {2} | TZ={3}" -f $cityText, $regionText, $countryText, $tzText)

        if ($countryText) {
            Add-UniqueItem $observedCountries ("$countryText".Trim().ToUpperInvariant())
        }
        if ($tzText) { $timezones["ipapi.is"] = "$tzText".Trim() }

        $hasRiskFlags = $false
        foreach ($rk in @("is_proxy", "is_vpn", "is_datacenter", "is_tor")) {
            if ($ipapis.PSObject.Properties.Name -contains $rk -and ($ipapis.$rk -is [bool])) {
                $hasRiskFlags = $true
            }
        }
        $flagSrc = $ipapis
        if (-not $hasRiskFlags) {
            try {
                $nc = Invoke-RestMethod -Uri "https://ip.net.coffee/api/ip/lookup/$IP" -Headers @{ "User-Agent" = "Mozilla/5.0" } -TimeoutSec 10
                if ($nc -and "$($nc.ip)".Trim() -eq $IP) {
                    foreach ($rk in @("is_proxy", "is_vpn", "is_datacenter", "is_tor")) {
                        if ($nc.PSObject.Properties.Name -contains $rk -and ($nc.$rk -is [bool])) {
                            $hasRiskFlags = $true
                        }
                    }
                    if ($hasRiskFlags) {
                        $flagSrc = $nc
                        if ($nc.company_type -and ("$($nc.company_type)".ToLowerInvariant() -notin @("isp", "business"))) {
                            Add-UniqueItem $warnings "跨库显示 Company 类型为 '$($nc.company_type)'（警惕 hosting/proxy 归属）"
                        }
                        if ($nc.asn_kind -and ("$($nc.asn_kind)".ToLowerInvariant() -notin @("isp", "residential"))) {
                            Add-UniqueItem $warnings "跨库显示 ASN 类型为 '$($nc.asn_kind)' 而非 'isp/residential'"
                        }
                    }
                }
            } catch {}
        }
        if ($hasRiskFlags) {
            $hasValidIpApiIs = $true
            $reachableSources++
            Write-Line ("  Flags    : proxy={0} | vpn={1} | datacenter={2} | tor={3} | abuser={4} | crawler={5}" -f `
                $flagSrc.is_proxy, $flagSrc.is_vpn, $flagSrc.is_datacenter, $flagSrc.is_tor, $flagSrc.is_abuser, $flagSrc.is_crawler)
            if ($flagSrc.is_proxy -eq $true) { Add-UniqueItem $vetoReasons "跨库风控标红 is_proxy=true" }
            if ($flagSrc.is_vpn -eq $true) { Add-UniqueItem $vetoReasons "跨库风控标红 is_vpn=true" }
            if ($flagSrc.is_datacenter -eq $true) { Add-UniqueItem $vetoReasons "跨库风控标红 is_datacenter=true" }
            if ($flagSrc.is_tor -eq $true) { Add-UniqueItem $vetoReasons "跨库风控标红 is_tor=true" }
            if ($flagSrc.PSObject.Properties.Name -contains "is_abuser" -and $flagSrc.is_abuser -eq $true) {
                Add-UniqueItem $warnings "跨库风控标红 is_abuser=true（存在历史滥用记录）"
            }
        } else {
            Add-UniqueItem $warnings "ipapi.is 响应缺少核心风险布尔标记（is_proxy/is_datacenter）"
        }

        try {
            $scamResp = Invoke-WebRequest -Uri "https://scamalytics.com/ip/$IP" -Headers @{ "User-Agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36" } -UseBasicParsing -TimeoutSec 10
            if ($scamResp.StatusCode -eq 200 -and $scamResp.Content -match '(?i)Fraud Score:\s*(\d+(?:\.\d+)?)\b') {
                $scamScore = [double]$Matches[1]
                Write-Line ("  Scamalytics: Fraud Score = {0} / 100" -f $scamScore)
                if ($scamScore -ge 15) {
                    Add-UniqueItem $vetoReasons "Scamalytics 欺诈分 $scamScore >= 15（Claude 红线要求 < 15）"
                } elseif ($scamScore -gt 10) {
                    Add-UniqueItem $warnings "Scamalytics 欺诈分 $scamScore（建议 <= 10 更稳妥）"
                }
            }
        } catch {}

        if ($ipapis.asn -and -not ($ipapis.asn -is [string]) -and $ipapis.asn.type -and "$($ipapis.asn.type)".ToLowerInvariant() -ne "isp") {
            Add-UniqueItem $warnings "ipapi.is 显示 ASN 类型为 '$($ipapis.asn.type)' 而非 'isp'"
        }
        if ($ipapis.company -and -not ($ipapis.company -is [string]) -and $ipapis.company.type -and ("$($ipapis.company.type)".ToLowerInvariant() -notin @("isp", "business"))) {
            Add-UniqueItem $warnings "ipapi.is 显示 Company 类型为 '$($ipapis.company.type)'（警惕 hosting/proxy 归属）"
        }
    } else {
        $errDetail = if ($ipapis -and $ipapis.error) { "$($ipapis.error)" } else { "空响应或限流" }
        Add-UniqueItem $warnings "ipapi.is 接口限流或返回错误：$errDetail"
        Write-Line "[警告] ipapi.is 接口限流或返回错误：$errDetail" "Yellow"
    }
} catch {
    Add-UniqueItem $warnings "ipapi.is 查询失败：$($_.Exception.Message)"
    Write-Line "[警告] ipapi.is 查询失败：$($_.Exception.Message)" "Yellow"
}

# 6. Claude 支持国家/地区红线校验
foreach ($cc in $observedCountries) {
    if ($cc -and ($UnsupportedClaudeRegions -contains $cc)) {
        $regionMsg = "出口国家/地区 $cc 不在 Claude 支持范围内"
        Write-Line "[一票否决] $regionMsg" "Red"
        Add-UniqueItem $vetoReasons $regionMsg
    }
}

# 7. RDAP 底层网段与实体归属核验 + 跨库时区标准偏移比对
Write-Section "5/5 RDAP 底层归属核验与跨库时区一致性"
$rdap = $null
foreach ($rdapUrl in @("https://rdap.org/ip/$IP", "https://rdap.arin.net/registry/ip/$IP")) {
    try {
        $candidate = Invoke-RestMethod -Uri $rdapUrl -TimeoutSec 12
        if ($candidate -and ($candidate.handle -or $candidate.startAddress -or $candidate.name)) {
            $rdap = $candidate
            break
        }
    } catch {
        continue
    }
}
$legacyRegex = '(?:^|[^0-9])199\d(?![0-9])|LEGACY'
if ($rdap) {
    $reachableSources++
    $regDate = ($rdap.events | Where-Object { $_.eventAction -eq "registration" } | Select-Object -First 1).eventDate
    $chgDate = ($rdap.events | Where-Object { $_.eventAction -eq "last changed" } | Select-Object -First 1).eventDate
    $entityList = Get-RdapEntityNames $rdap.entities
    $entityJoined = ($entityList -join "; ")
    $isLegacy = [bool](
        ($regDate -and ("$regDate" -match '^199\d(?![0-9])')) -or
        ($rdap.name -and ("$($rdap.name)" -match $legacyRegex)) -or
        ($entityJoined -and ($entityJoined -match $legacyRegex))
    )
    $rdapInfo = @{
        range          = "$($rdap.startAddress) - $($rdap.endAddress)"
        handle         = "$($rdap.handle)"
        name           = "$($rdap.name)"
        entities       = $entityJoined
        registration   = "$regDate"
        last_changed   = "$chgDate"
        legacy_suspect = $isLegacy
    }
    Write-Line ("  Range    : {0}" -f $rdapInfo.range)
    Write-Line ("  Handle   : {0} | Name: {1}" -f $rdapInfo.handle, $rdapInfo.name)
    Write-Line ("  Entities : {0}" -f $entityJoined)
    Write-Line ("  Dates    : registration={0} | last_changed={1}" -f $regDate, $chgDate)
    if ($isLegacy) {
        Add-UniqueItem $warnings "RDAP 命中 1990s/LEGACY 遗留段特征（Name=$($rdap.name)），请重点核对底层实体是否与广播 ASN 属于同一正规 ISP，警惕套壳广播"
    }
} else {
    Add-UniqueItem $warnings "RDAP 查询失败（rdap.org / rdap.arin.net 均未返回有效响应）"
    Write-Line "[警告] RDAP 查询失败。" "Yellow"
}

Write-Line ""
Write-Line "  跨库时区对比：" "Cyan"
foreach ($k in $timezones.Keys) {
    Write-Line ("    - {0,-10}: {1}" -f $k, $timezones[$k])
}

$uniqueRawTz = @($timezones.Values | Where-Object { $_ } | Select-Object -Unique)
$uniqueCanonTz = @($timezones.Values | Where-Object { $_ } | ForEach-Object { Resolve-CanonicalTz $_ } | Select-Object -Unique)
$tzConsistent = $null
$tzDriftHours = $null

if ($timezones.Count -lt 2) {
    $tzConsistent = $null
    $tzMsg = if ($uniqueRawTz.Count -eq 1) {
        "仅单数据源返回时区（$($uniqueRawTz[0])），跨库时区一致性样本不足（需 >= 2 个源）"
    } else {
        "跨库时区未测定（有效时区数据源不足 2 个）"
    }
    Write-Line "  [待复核] $tzMsg" "Yellow"
    Add-UniqueItem $warnings $tzMsg
} elseif ($uniqueCanonTz.Count -eq 1) {
    $tzConsistent = $true
    $tzDriftHours = 0.0
    Write-Line ("  [通过] 已查多库时区一致：{0}" -f $uniqueCanonTz[0]) "Green"
} else {
    $tzConsistent = $false
    $offsets = New-Object System.Collections.Generic.List[double]
    foreach ($tzVal in $timezones.Values) {
        $off = Get-StandardTzOffsetHours $tzVal
        if ($null -ne $off) {
            $offsets.Add([double]$off)
        }
    }
    $joinedTz = ($uniqueRawTz -join " vs ")
    if ($offsets.Count -ge 2) {
        $maxOff = ($offsets | Measure-Object -Maximum).Maximum
        $minOff = ($offsets | Measure-Object -Minimum).Minimum
        $tzDriftHours = [math]::Round(($maxOff - $minOff), 2)
    }
    if ($null -ne $tzDriftHours -and $tzDriftHours -ge 2.0) {
        $splitMsg = "跨库时区严重分裂 $tzDriftHours 小时（$joinedTz），疑似跨区广播/定位漂移"
        Write-Line "  [一票否决] $splitMsg" "Red"
        Add-UniqueItem $vetoReasons $splitMsg
    } else {
        $diffMsg = "跨库时区存在差异（$joinedTz），请人工核对地理位置一致性"
        Write-Line "  [警告] $diffMsg" "Yellow"
        Add-UniqueItem $warnings $diffMsg
    }
}

$deepChecked = [bool]($hasIpApiTarget -and $hasValidIpApiIs)
if (-not $hasIpApiTarget) {
    Add-UniqueItem $warnings "缺少 ip-api.com 目标与同 /24 邻居风控核验结果"
}
if (-not $hasValidIpApiIs) {
    Add-UniqueItem $warnings "缺少 ipapi.is 跨库代理/机房风控核验结果"
}

$reviewLinks = [ordered]@{
    ipinfo           = "https://ipinfo.io/$IP"
    scamalytics      = "https://scamalytics.com/ip/$IP"
    ip2location      = "https://www.ip2location.com/$IP"
    ippure           = "https://ippure.com/"
    netcoffee_claude = "https://ip.net.coffee/claude/"
}

if ($vetoReasons.Count -gt 0) {
    $verdict = "veto"
} elseif ($reachableSources -lt 2) {
    $verdict = "unknown"
    Add-UniqueItem $warnings "可达数据源不足 2 个，无法给出可靠结论，请检查网络或限流后重试"
} elseif (-not $deepChecked -or $warnings.Count -gt 0) {
    $verdict = "warn"
} else {
    $verdict = "pass"
}

if ($Json) {
    [ordered]@{
        ip                    = $IP
        checked_at            = (Get-Date).ToUniversalTime().ToString("o")
        verdict               = $verdict
        deep_checked          = $deepChecked
        reachable_sources     = $reachableSources
        veto_reasons          = @($vetoReasons)
        warnings              = @($warnings)
        neighbors             = $neighborStats
        timezones             = $timezones
        timezone_consistent   = $tzConsistent
        timezone_drift_hours  = $tzDriftHours
        rdap                  = $rdapInfo
        review_links          = $reviewLinks
    } | ConvertTo-Json -Depth 6
    exit 0
}

Write-Section "初筛汇总结论"
if ($verdict -eq "veto") {
    Write-Host "结论：【直接淘汰 / 一票否决】不建议将此 IP 用于 Claude 账号或订阅！" -ForegroundColor Red
    Write-Host "否决原因：" -ForegroundColor Red
    foreach ($v in $vetoReasons) { Write-Host "  - $v" -ForegroundColor Red }
} elseif ($verdict -eq "unknown") {
    Write-Host "结论：【待复核 / 数据源不足】可达数据源不足 2 个，严禁当作初筛通过，请稍后重试并人工核验！" -ForegroundColor Yellow
} elseif ($verdict -eq "warn") {
    Write-Host "结论：【待复核 / 需人工重点复核】未触发硬性否决，但存在风险提示或核心风控源缺失，请务必逐项完成下方 5 站终审！" -ForegroundColor Yellow
} else {
    Write-Host "结论：【自动初筛通过】可继续进入下方 5 大网站人工终审（任意一项标红仍须淘汰）！" -ForegroundColor Green
}

if ($warnings.Count -gt 0) {
    Write-Host ""
    Write-Host "需重点人工复核的提示：" -ForegroundColor Yellow
    foreach ($w in $warnings) { Write-Host "  - $w" -ForegroundColor Yellow }
}

Write-Host ""
Write-Host "必测 5 大网站直达链接（全部通过方可正式使用）：" -ForegroundColor Cyan
Write-Host "  1. ipinfo.io       : $($reviewLinks.ipinfo)  (要求: Privacy=false, Anycast=false, AS Type=ISP)"
Write-Host "  2. Scamalytics     : $($reviewLinks.scamalytics)  (要求: Fraud Score < 15, <=10 最佳)"
Write-Host "  3. IP2Location     : $($reviewLinks.ip2location)  (要求: Anonymous Proxy=No, Fixed Line ISP, 非 DCH/VPN)"
Write-Host "  4. IPPure          : $($reviewLinks.ippure)  (查 $IP，要求: 原生IP + 住宅IP + 低纯净系数)"
Write-Host "  5. NetCoffee Claude: $($reviewLinks.netcoffee_claude)  (连上代理开 TUN 后测出口一致 + DNS/WebRTC 全绿)"
Write-Host ""
