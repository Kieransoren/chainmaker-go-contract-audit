$ErrorActionPreference = "Stop"

$scriptArgs = @($args)
$distro = "Ubuntu-22.04"
$runWebScript = Join-Path $PSScriptRoot "run-web.sh"
$auditBinary = Join-Path $PSScriptRoot "build\audit-linux"

if (-not (Test-Path -LiteralPath $runWebScript -PathType Leaf)) {
    [Console]::Error.WriteLine("找不到启动脚本：$runWebScript。请在包含 run-web.sh 的工程根目录运行。")
    exit 4
}

if (-not (Test-Path -LiteralPath $auditBinary -PathType Leaf)) {
    [Console]::Error.WriteLine("找不到可执行文件：$auditBinary。请确认工程包已完整解压，或按 README.md 完成源码构建与复制。")
    exit 4
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    [Console]::Error.WriteLine("未找到 wsl.exe。请先安装 WSL 及 $distro，再重新运行。")
    exit 4
}

$listenAddress = "127.0.0.1:8787"
$listenMissingValue = $false
for ($i = 0; $i -lt $scriptArgs.Count; $i++) {
    $arg = [string]$scriptArgs[$i]
    if ($arg -eq "--") {
        break
    }
    if ($arg -eq "--listen" -or $arg -eq "-listen") {
        if ($i + 1 -lt $scriptArgs.Count) {
            $listenAddress = [string]$scriptArgs[$i + 1]
            $i++
        } else {
            $listenMissingValue = $true
        }
    } elseif ($arg -like "--listen=*") {
        $listenAddress = $arg.Substring(9)
    } elseif ($arg -like "-listen=*") {
        $listenAddress = $arg.Substring(8)
    }
}

function Test-LoopbackPortBusy {
    param(
        [Parameter(Mandatory = $true)][string]$HostIp,
        [Parameter(Mandatory = $true)][int]$Port,
        [Parameter(Mandatory = $true)][string]$DistroName
    )

    try {
        $listeners = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        foreach ($ep in $listeners) {
            if ($ep.Port -ne $Port) {
                continue
            }
            $ipText = $ep.Address.ToString()
            if ($HostIp -eq "127.0.0.1" -and ($ipText -eq "127.0.0.1" -or $ipText -eq "0.0.0.0")) {
                return "Windows"
            }
            if ($HostIp -eq "::1" -and ($ipText -eq "::1" -or $ipText -eq "::")) {
                return "Windows"
            }
        }
    } catch {
        # 只读探测失败时继续尝试 WSL 侧检查，不阻断正常启动。
    }

    try {
        $ssLines = & wsl.exe --distribution $DistroName --exec ss -H -ltn "sport = :$Port" 2>$null
        if ($LASTEXITCODE -eq 0 -and $ssLines) {
            foreach ($line in @($ssLines)) {
                $parts = ([string]$line).Trim() -split '\s+'
                if ($parts.Count -lt 4) {
                    continue
                }
                $localEp = $parts[3]
                if ($HostIp -eq "127.0.0.1" -and (
                    $localEp -eq "127.0.0.1:$Port" -or
                    $localEp -eq "0.0.0.0:$Port" -or
                    $localEp -eq "*:$Port" -or
                    $localEp -eq "[::]:$Port"
                )) {
                    return "WSL ($DistroName)"
                }
                if ($HostIp -eq "::1" -and (
                    $localEp -eq "[::1]:$Port" -or
                    $localEp -eq "[::]:$Port" -or
                    $localEp -eq "*:$Port"
                )) {
                    return "WSL ($DistroName)"
                }
            }
        }
    } catch {
        # 交由后续 run-web.sh 启动时处理。
    }

    return $null
}

if (-not $listenMissingValue) {
    $hostIp = $null
    $port = 0
    if ($listenAddress -match '^(?:(127\.0\.0\.1)|\[(::1)\]):([0-9]+)$') {
        $hostIp = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
        if (-not [int]::TryParse($Matches[3], [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
            [Console]::Error.WriteLine("监听端口无效：$listenAddress。端口必须位于 1 到 65535 之间。")
            exit 4
        }
    } else {
        [Console]::Error.WriteLine("监听地址必须为显式回环 IP 和端口（例如 127.0.0.1:8787 或 [::1]:8787），当前值：$listenAddress")
        exit 4
    }

    $occupiedSide = Test-LoopbackPortBusy -HostIp $hostIp -Port $port -DistroName $distro
    if ($occupiedSide) {
        $nextPort = if ($port -lt 65535) { $port + 1 } else { 8788 }
        $displayAddr = if ($hostIp -eq "::1") { "[::1]:$port" } else { "127.0.0.1:$port" }
        $suggestedAddr = if ($hostIp -eq "::1") { "[::1]:$nextPort" } else { "127.0.0.1:$nextPort" }
        [Console]::Error.WriteLine("端口冲突：$displayAddr 已在 $occupiedSide 侧被占用。为避免误伤现有服务，脚本不会自动结束占用进程。")
        [Console]::Error.WriteLine("若已有工作台在运行，可直接访问 http://$displayAddr 或到原终端按 Ctrl+C 停止；")
        [Console]::Error.WriteLine("也可改用其他回环端口启动：.\start-web.ps1 --listen $suggestedAddr")
        exit 4
    }
}

& wsl.exe --distribution $distro --cd $PSScriptRoot --exec bash ./run-web.sh @scriptArgs
exit $LASTEXITCODE
