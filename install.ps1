# Olem One-Command Installer for Windows (PowerShell 5.1+ / pwsh 7+)
# Usage:
#   irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
#   $env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
#   $env:OLEM_HOSTS='agy,claude'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex

param(
    [string]$Version = $(if ($env:OLEM_VERSION) { $env:OLEM_VERSION } else { 'latest' }),
    [string]$Repo = $(if ($env:OLEM_REPO) { $env:OLEM_REPO } else { 'SuperGness/olem' }),
    [string]$InstallDir = $(if ($env:OLEM_INSTALL_DIR) {
        $env:OLEM_INSTALL_DIR
    } elseif ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'olem\bin'
    } else {
        Join-Path $HOME '.local\bin'
    }),
    [string]$Mode = $env:OLEM_MODE,
    [string]$Hosts = $(if ($env:OLEM_HOSTS) { $env:OLEM_HOSTS } elseif ($env:OLEM_HOST) { $env:OLEM_HOST } else { '' }),
    [switch]$Yes,
    [switch]$NoSetup,
    [string]$FromArchive = $env:OLEM_ARCHIVE,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$DisplayMode = if ($Mode) { $Mode } else { 'saved or full' }
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # Ignore on runtimes where TLS policy is managed by the OS.
}

if ($Help.IsPresent) {
    @"
Olem Installer (Windows PowerShell)

Detects installed AI coding tools (Google Antigravity, Claude Code, Codex CLI,
DeepSeek Harness) and lets you interactively check which ones to configure.

Parameters:
  -Version <vX.Y.Z|latest>   Release version to install (default: latest)
  -Repo <owner/repo>         GitHub repository (default: SuperGness/olem)
  -InstallDir <dir>          Target directory for olem.exe
  -Mode <lite|full|ultra>    Mode passed to ``olem setup`` (default: saved mode or full)
  -Hosts <list>              Comma-separated hosts without prompting
                             (agy,claude,codex,dsh,pi, all, or none)
  -Yes                       Non-interactive mode: auto-configure detected hosts
  -NoSetup                   Only install olem.exe; skip host configuration
  -FromArchive <path>        Install from a local .zip archive (offline / CI)
  -Help                      Show this help message

Environment Variables:
  OLEM_VERSION, OLEM_REPO, OLEM_INSTALL_DIR, OLEM_MODE,
  OLEM_HOSTS / OLEM_HOST, OLEM_YES=1, OLEM_NO_SETUP=1, OLEM_NON_INTERACTIVE=1
"@
    exit 0
}

$IsYes = $Yes.IsPresent -or ($env:OLEM_YES -in @('1', 'true', 'yes'))
$IsNoSetup = $NoSetup.IsPresent -or ($env:OLEM_NO_SETUP -in @('1', 'true', 'yes'))
$LocalArchive = $FromArchive

function Write-OlemLog([string]$Message) {
    Write-Host "[olem-install] $Message"
}

function Test-OlemInteractiveConsole {
    if ($env:CI -in @('1', 'true', 'yes') -or $env:OLEM_NON_INTERACTIVE -in @('1', 'true', 'yes')) {
        return $false
    }
    if (-not [Environment]::UserInteractive) {
        return $false
    }
    try {
        return (-not [Console]::IsInputRedirected) -and (-not [Console]::IsOutputRedirected)
    } catch {
        return $false
    }
}

function Format-OlemHomePath([string]$PathValue) {
    if (-not $PathValue) { return $PathValue }
    $normHome = $HOME.TrimEnd('\', '/')
    if ($PathValue -ieq $normHome) { return '~' }
    if ($PathValue.StartsWith("$normHome\", [System.StringComparison]::OrdinalIgnoreCase) -or
        $PathValue.StartsWith("$normHome/", [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $PathValue.Substring($normHome.Length + 1).Replace('\', '/')
        return "~/$rel"
    }
    return $PathValue
}

function Get-OlemManagedVersion([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction Stop
        $startIdx = $raw.IndexOf('<!-- OLEM_MANAGED_START -->')
        if ($startIdx -lt 0) { return $null }
        $endIdx = $raw.IndexOf('<!-- OLEM_MANAGED_END -->', $startIdx)
        if ($endIdx -lt 0) { return $null }
        $block = $raw.Substring($startIdx, $endIdx - $startIdx)
        if ($block -match '(?m)^## Olem .*, v([0-9][^\)\r\n]*)') {
            return $Matches[1].Trim()
        }
    } catch {
        return $null
    }
    return $null
}

function Get-OlemDetectedHosts {
    $items = @()

    # 1. Google Antigravity
    $agyRoot = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $HOME '.gemini' }
    $agyCfg = Join-Path $agyRoot 'config'
    $agySignals = @()
    if (Test-Path -LiteralPath $agyRoot) { $agySignals += (Format-OlemHomePath $agyRoot) }
    if (Get-Command agy -ErrorAction SilentlyContinue) { $agySignals += 'agy' }
    $agyPlugin = Join-Path $agyCfg 'plugins\olem\plugin.json'
    $agyMcp = Join-Path $agyCfg 'plugins\olem\mcp_config.json'
    $agyConfigured = $false
    $agyVer = $null
    if ((Test-Path -LiteralPath $agyPlugin) -and (Test-Path -LiteralPath $agyMcp)) {
        $mcpRaw = Get-Content -LiteralPath $agyMcp -Raw -ErrorAction SilentlyContinue
        if ($mcpRaw -and $mcpRaw.Contains('"olem"')) {
            $agyConfigured = $true
            $agyVer = Get-OlemManagedVersion (Join-Path $agyCfg 'plugins\olem\rules\AGENTS.md')
        }
    }
    $agyDetected = ($agySignals.Count -gt 0) -or $agyConfigured
    $items += [pscustomobject]@{
        Id                = 'agy'
        Name              = 'Google Antigravity'
        Detected          = $agyDetected
        Configured        = $agyConfigured
        ConfiguredVersion = $agyVer
        Signals           = $agySignals
        Checked           = $agyDetected
    }

    # 2. Claude Code
    $claudeDir = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
    $claudeJson = Join-Path $HOME '.claude.json'
    $claudeSignals = @()
    if (Test-Path -LiteralPath $claudeDir) { $claudeSignals += (Format-OlemHomePath $claudeDir) }
    if (Test-Path -LiteralPath $claudeJson) { $claudeSignals += (Format-OlemHomePath $claudeJson) }
    if (Get-Command claude -ErrorAction SilentlyContinue) { $claudeSignals += 'claude' }
    $claudeConfigured = $false
    $claudeVer = $null
    if (Test-Path -LiteralPath $claudeJson) {
        $cjRaw = Get-Content -LiteralPath $claudeJson -Raw -ErrorAction SilentlyContinue
        if ($cjRaw -and $cjRaw.Contains('"mcpServers"') -and $cjRaw.Contains('"olem"')) {
            $claudeConfigured = $true
            $claudeVer = Get-OlemManagedVersion (Join-Path $claudeDir 'CLAUDE.md')
        }
    }
    $claudeDetected = ($claudeSignals.Count -gt 0) -or $claudeConfigured
    $items += [pscustomobject]@{
        Id                = 'claude'
        Name              = 'Claude Code'
        Detected          = $claudeDetected
        Configured        = $claudeConfigured
        ConfiguredVersion = $claudeVer
        Signals           = $claudeSignals
        Checked           = $claudeDetected
    }

    # 3. Codex CLI
    $codexDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
    $codexSignals = @()
    if (Test-Path -LiteralPath $codexDir) { $codexSignals += (Format-OlemHomePath $codexDir) }
    if (Get-Command codex -ErrorAction SilentlyContinue) { $codexSignals += 'codex' }
    $codexToml = Join-Path $codexDir 'config.toml'
    $codexConfigured = $false
    $codexVer = $null
    if (Test-Path -LiteralPath $codexToml) {
        $ctRaw = Get-Content -LiteralPath $codexToml -Raw -ErrorAction SilentlyContinue
        if ($ctRaw -and ($ctRaw -match '\[mcp_servers\.olem\]')) {
            $codexConfigured = $true
            $codexVer = Get-OlemManagedVersion (Join-Path $codexDir 'AGENTS.md')
        }
    }
    $codexDetected = ($codexSignals.Count -gt 0) -or $codexConfigured
    $items += [pscustomobject]@{
        Id                = 'codex'
        Name              = 'Codex CLI'
        Detected          = $codexDetected
        Configured        = $codexConfigured
        ConfiguredVersion = $codexVer
        Signals           = $codexSignals
        Checked           = $codexDetected
    }

    # 4. DeepSeek Harness (dsh)
    $dshDir = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
    $dshSignals = @()
    if (Test-Path -LiteralPath $dshDir) { $dshSignals += (Format-OlemHomePath $dshDir) }
    if (Get-Command dsh -ErrorAction SilentlyContinue) { $dshSignals += 'dsh' }
    $dshConfigured = $false
    $dshVer = $null
    $dshProfiles = Join-Path $dshDir 'profiles'
    if (Test-Path -LiteralPath $dshProfiles) {
        $patches = Get-ChildItem -Path $dshProfiles -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'cordis.patch.yml' } |
            Where-Object { Test-Path -LiteralPath $_ }
        foreach ($p in $patches) {
            $pRaw = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue
            if ($pRaw -and $pRaw.Contains('mcp-olem')) {
                $dshConfigured = $true
                break
            }
        }
    }
    if ($dshConfigured) {
        $dshVer = Get-OlemManagedVersion (Join-Path $dshDir 'AGENTS.md')
    }
    $dshDetected = ($dshSignals.Count -gt 0) -or $dshConfigured
    $items += [pscustomobject]@{
        Id                = 'dsh'
        Name              = 'DeepSeek Harness (dsh)'
        Detected          = $dshDetected
        Configured        = $dshConfigured
        ConfiguredVersion = $dshVer
        Signals           = $dshSignals
        Checked           = $dshDetected
    }

    # 5. Pi Coding Agent
    $piDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME '.pi\agent' }
    $piSignals = @()
    if (Test-Path -LiteralPath $piDir) { $piSignals += (Format-OlemHomePath $piDir) }
    if (Get-Command pi -ErrorAction SilentlyContinue) { $piSignals += 'pi' }
    $piConfigured = $false
    $piVer = $null
    $piMcp = Join-Path $piDir 'mcp.json'
    if (Test-Path -LiteralPath $piMcp) {
        $pmRaw = Get-Content -LiteralPath $piMcp -Raw -ErrorAction SilentlyContinue
        if ($pmRaw -and $pmRaw.Contains('"mcpServers"') -and $pmRaw.Contains('"olem"')) {
            $piConfigured = $true
            $piVer = Get-OlemManagedVersion (Join-Path $piDir 'AGENTS.md')
        }
    }
    $piDetected = ($piSignals.Count -gt 0) -or $piConfigured
    $items += [pscustomobject]@{
        Id                = 'pi'
        Name              = 'Pi Coding Agent'
        Detected          = $piDetected
        Configured        = $piConfigured
        ConfiguredVersion = $piVer
        Signals           = $piSignals
        Checked           = $piDetected
    }

    return $items
}

function Resolve-OlemExplicitHosts([string]$RawHosts) {
    $lower = ($RawHosts -replace '\s+', '').ToLowerInvariant()
    if (-not $lower) { return '' }
    if ($lower -eq 'none') { return 'NONE' }
    if ($lower -eq 'all') { return 'agy,claude,codex,dsh,pi' }

    $resolved = [System.Collections.Generic.List[string]]::new()
    foreach ($tok in ($lower -split ',')) {
        if (-not $tok) { continue }
        $mapped = switch ($tok) {
            'agy'         { 'agy' }
            'antigravity' { 'agy' }
            'claude'      { 'claude' }
            'claude-code' { 'claude' }
            'codex'       { 'codex' }
            'dsh'         { 'dsh' }
            'deepseek'    { 'dsh' }
            'pi'          { 'pi' }
            default       { throw "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, all, none." }
        }
        if (-not $resolved.Contains($mapped)) {
            $resolved.Add($mapped)
        }
    }
    return ($resolved -join ',')
}

function Write-OlemPaddedLine([string]$Text, [string]$Color = 'Gray', [switch]$NoNewline) {
    Write-Host $Text -ForegroundColor $Color -NoNewline:$NoNewline
}

function Clear-OlemLineTail([int]$PrintedLength) {
    try {
        $width = [Console]::BufferWidth - 1
        if ($width -gt $PrintedLength) {
            Write-Host (' ' * ($width - $PrintedLength)) -NoNewline
        }
    } catch {
        # Ignore when buffer width is unavailable
    }
    Write-Host ''
}

function Show-OlemHostSelector([object[]]$HostItems, [string]$ActiveMode) {
    $cursor = 0
    for ($i = 0; $i -lt $HostItems.Count; $i++) {
        if ($HostItems[$i].Detected) { $cursor = $i; break }
    }

    $totalLines = $HostItems.Count + 6
    $origCursorVisible = $true
    $origTreatCtrlC = $false
    try { $origCursorVisible = [Console]::CursorVisible } catch {}
    try { $origTreatCtrlC = [Console]::TreatControlCAsInput } catch {}

    $startTop = -1
    $outcome = 'confirm'

    try {
        try { [Console]::CursorVisible = $false } catch {}
        try { [Console]::TreatControlCAsInput = $true } catch {}

        while ($true) {
            if ($startTop -ge 0) {
                try { [Console]::SetCursorPosition(0, $startTop) } catch {}
            }

            $l1 = "*  Olem Installer (mode=$ActiveMode)"
            Write-OlemPaddedLine '*  ' 'Cyan' -NoNewline
            Write-OlemPaddedLine 'Olem Installer ' 'White' -NoNewline
            Write-OlemPaddedLine "(mode=$ActiveMode)" 'DarkGray' -NoNewline
            Clear-OlemLineTail $l1.Length

            $l2 = '|  Select AI coding tools to configure globally:'
            Write-OlemPaddedLine '|  ' 'Cyan' -NoNewline
            Write-OlemPaddedLine 'Select AI coding tools to configure globally:' 'White' -NoNewline
            Clear-OlemLineTail $l2.Length

            $l3 = '|  Up/Down move · Space toggle · a all · d detected · Enter install · q cancel'
            Write-OlemPaddedLine '|  ' 'Cyan' -NoNewline
            Write-OlemPaddedLine 'Up/Down move · Space toggle · a all · d detected · Enter install · q cancel' 'DarkGray' -NoNewline
            Clear-OlemLineTail $l3.Length

            Write-OlemPaddedLine '|' 'Cyan' -NoNewline
            Clear-OlemLineTail 1

            for ($i = 0; $i -lt $HostItems.Count; $i++) {
                $item = $HostItems[$i]
                $isActive = ($i -eq $cursor)
                $ptr = if ($isActive) { '>' } else { ' ' }
                $box = if ($item.Checked) { '[x]' } else { '[ ]' }
                $paddedName = $item.Name.PadRight(24)

                $sigText = ''
                if ($item.Signals.Count -gt 0) {
                    $topSigs = ($item.Signals | Select-Object -First 2) -join ', '
                    $sigText = " ($topSigs)"
                }
                $cfgText = ''
                if ($item.Configured) {
                    $cfgText = if ($item.ConfiguredVersion) { " · configured v$($item.ConfiguredVersion)" } else { ' · configured' }
                }

                Write-OlemPaddedLine '|  ' 'Cyan' -NoNewline
                Write-OlemPaddedLine "$ptr " $(if ($isActive) { 'Cyan' } else { 'Gray' }) -NoNewline
                Write-OlemPaddedLine "$box " $(if ($item.Checked) { 'Green' } else { 'DarkGray' }) -NoNewline
                Write-OlemPaddedLine "$paddedName " $(if ($isActive) { 'White' } else { 'Gray' }) -NoNewline

                $metaLen = 0
                if ($item.Detected) {
                    Write-OlemPaddedLine 'detected' 'Green' -NoNewline
                    $metaLen += 8
                    if ($sigText) {
                        Write-OlemPaddedLine $sigText 'DarkGray' -NoNewline
                        $metaLen += $sigText.Length
                    }
                } else {
                    Write-OlemPaddedLine 'not detected' 'DarkGray' -NoNewline
                    $metaLen += 12
                }
                if ($cfgText) {
                    Write-OlemPaddedLine $cfgText 'Cyan' -NoNewline
                    $metaLen += $cfgText.Length
                }
                Clear-OlemLineTail (3 + 2 + 4 + 25 + $metaLen)
            }

            Write-OlemPaddedLine '|' 'Cyan' -NoNewline
            Clear-OlemLineTail 1

            $checkedCount = @($HostItems | Where-Object { $_.Checked }).Count
            $detectedCount = @($HostItems | Where-Object { $_.Detected }).Count
            if ($checkedCount -gt 0) {
                $f1 = "$checkedCount selected"
                $f2 = ' — press Enter to install'
                Write-OlemPaddedLine '\  ' 'Cyan' -NoNewline
                Write-OlemPaddedLine $f1 'Green' -NoNewline
                Write-OlemPaddedLine $f2 'DarkGray' -NoNewline
                Clear-OlemLineTail (3 + $f1.Length + $f2.Length)
            } elseif ($detectedCount -gt 0) {
                $f = '0 selected — press Space to toggle, or Enter for binary-only'
                Write-OlemPaddedLine '\  ' 'Cyan' -NoNewline
                Write-OlemPaddedLine $f 'DarkGray' -NoNewline
                Clear-OlemLineTail (3 + $f.Length)
            } else {
                $f = 'No tools auto-detected — Space to check, or Enter for binary-only'
                Write-OlemPaddedLine '\  ' 'Cyan' -NoNewline
                Write-OlemPaddedLine $f 'DarkGray' -NoNewline
                Clear-OlemLineTail (3 + $f.Length)
            }

            if ($startTop -lt 0) {
                try {
                    $startTop = [Math]::Max(0, [Console]::CursorTop - $totalLines)
                } catch {
                    $startTop = 0
                }
            }

            $key = [Console]::ReadKey($true)
            $isCtrlC = (($key.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and ($key.Key -eq [ConsoleKey]::C)
            if ($isCtrlC -or $key.Key -eq [ConsoleKey]::Escape -or $key.Key -eq [ConsoleKey]::Q) {
                $outcome = 'cancel'
                break
            }
            switch ($key.Key) {
                ([ConsoleKey]::UpArrow) {
                    $cursor = ($cursor + $HostItems.Count - 1) % $HostItems.Count
                }
                ([ConsoleKey]::K) {
                    $cursor = ($cursor + $HostItems.Count - 1) % $HostItems.Count
                }
                ([ConsoleKey]::DownArrow) {
                    $cursor = ($cursor + 1) % $HostItems.Count
                }
                ([ConsoleKey]::J) {
                    $cursor = ($cursor + 1) % $HostItems.Count
                }
                ([ConsoleKey]::Spacebar) {
                    $HostItems[$cursor].Checked = -not $HostItems[$cursor].Checked
                }
                ([ConsoleKey]::A) {
                    $allChecked = (@($HostItems | Where-Object { $_.Checked }).Count -eq $HostItems.Count)
                    foreach ($it in $HostItems) { $it.Checked = -not $allChecked }
                }
                ([ConsoleKey]::D) {
                    foreach ($it in $HostItems) { $it.Checked = $it.Detected }
                }
                ([ConsoleKey]::D1) { $cursor = 0; $HostItems[0].Checked = -not $HostItems[0].Checked }
                ([ConsoleKey]::NumPad1) { $cursor = 0; $HostItems[0].Checked = -not $HostItems[0].Checked }
                ([ConsoleKey]::D2) { $cursor = 1; $HostItems[1].Checked = -not $HostItems[1].Checked }
                ([ConsoleKey]::NumPad2) { $cursor = 1; $HostItems[1].Checked = -not $HostItems[1].Checked }
                ([ConsoleKey]::D3) { $cursor = 2; $HostItems[2].Checked = -not $HostItems[2].Checked }
                ([ConsoleKey]::NumPad3) { $cursor = 2; $HostItems[2].Checked = -not $HostItems[2].Checked }
                ([ConsoleKey]::D4) { $cursor = 3; $HostItems[3].Checked = -not $HostItems[3].Checked }
                ([ConsoleKey]::NumPad4) { $cursor = 3; $HostItems[3].Checked = -not $HostItems[3].Checked }
                ([ConsoleKey]::D5) { $cursor = 4; $HostItems[4].Checked = -not $HostItems[4].Checked }
                ([ConsoleKey]::NumPad5) { $cursor = 4; $HostItems[4].Checked = -not $HostItems[4].Checked }
                ([ConsoleKey]::Enter) {
                    $outcome = 'confirm'
                    break
                }
            }
            if ($key.Key -eq [ConsoleKey]::Enter) {
                break
            }
        }
    } finally {
        if ($startTop -ge 0) {
            try {
                [Console]::SetCursorPosition(0, $startTop)
                $blank = ' ' * ([Math]::Max(1, [Console]::BufferWidth - 1))
                for ($r = 0; $r -lt $totalLines; $r++) {
                    Write-Host $blank
                }
                [Console]::SetCursorPosition(0, $startTop)
            } catch {}
        }
        try { [Console]::TreatControlCAsInput = $origTreatCtrlC } catch {}
        try { [Console]::CursorVisible = $origCursorVisible } catch {}
    }

    if ($outcome -eq 'cancel') {
        Write-Host 'Installation cancelled — no files were modified.' -ForegroundColor Yellow
        return $null
    }

    $selected = @($HostItems | Where-Object { $_.Checked })
    if ($selected.Count -gt 0) {
        $names = ($selected | ForEach-Object { $_.Name }) -join ', '
        Write-Host "Selected tools: $names" -ForegroundColor Cyan
        return (($selected | ForEach-Object { $_.Id }) -join ',')
    } else {
        Write-Host 'No tools selected — installing olem binary only.' -ForegroundColor Cyan
        return ''
    }
}

function Get-OlemTargetTriple {
    $arch = ''
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    } catch {
        $rawArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        switch (($rawArch + '').ToLowerInvariant()) {
            'arm64' { $arch = 'arm64' }
            'amd64' { $arch = 'x64' }
            default { $arch = $rawArch }
        }
    }
    switch ($arch) {
        'arm64' { return 'aarch64-pc-windows-msvc' }
        'x64'   { return 'x86_64-pc-windows-msvc' }
        default { throw "Unsupported Windows CPU architecture: $arch" }
    }
}

function Resolve-LatestTag([string]$RepoSlug) {
    $apiUrl = "https://api.github.com/repos/$RepoSlug/releases/latest"
    $headers = @{ 'User-Agent' = 'olem-installer-ps1' }
    $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers
    if (-not $resp.tag_name) {
        throw "Could not resolve latest release tag from $apiUrl"
    }
    return [string]$resp.tag_name
}

function Normalize-OlemPathEntry([string]$Entry) {
    if (-not $Entry) { return '' }
    $trimmed = $Entry.Trim().Trim('"').Trim().Replace('/', '\')
    $noTrail = $trimmed.TrimEnd('\')
    if ($noTrail.Length -eq 2 -and $noTrail.EndsWith(':')) {
        return "$noTrail\"
    }
    return $noTrail
}

function Send-OlemEnvSettingChange {
    try {
        if (-not ('OlemInternal.NativeEnv' -as [type])) {
            $memberDef = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(
    IntPtr hWnd,
    uint Msg,
    UIntPtr wParam,
    string lParam,
    uint fuFlags,
    uint uTimeout,
    out UIntPtr lpdwResult);
'@
            Add-Type -Namespace 'OlemInternal' -Name 'NativeEnv' -MemberDefinition $memberDef -ErrorAction Stop | Out-Null
        }
        $result = [UIntPtr]::Zero
        [void][OlemInternal.NativeEnv]::SendMessageTimeout(
            [IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 0x0002, 1000, [ref]$result
        )
    } catch {
        # Best-effort broadcast; registry value is already persisted.
    }
}

function Add-OlemToUserPath([string]$TargetDir) {
    $normTarget = Normalize-OlemPathEntry $TargetDir
    if (-not $normTarget) { return $false }

    $regKey = $null
    try {
        $regKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        $existing = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $existingKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        try {
            $existingKind = $regKey.GetValueKind('Path')
        } catch {
            $existingKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        }

        $entries = if ($existing) { $existing -split ';' } else { @() }
        foreach ($entry in $entries) {
            if (-not $entry -or -not $entry.Trim()) { continue }
            $normEntry = Normalize-OlemPathEntry $entry
            if ($normEntry -ieq $normTarget) {
                return $false
            }
            if ($entry.Contains('%')) {
                $expanded = Normalize-OlemPathEntry ([Environment]::ExpandEnvironmentVariables($entry))
                if ($expanded -ieq $normTarget) {
                    return $false
                }
            }
        }

        $cleanTail = if ($existing) { $existing.Trim().TrimStart(';') } else { '' }
        $newPath = if ($cleanTail) { "$normTarget;$cleanTail" } else { $normTarget }
        $writeKind = if ($existingKind -eq [Microsoft.Win32.RegistryValueKind]::String -and (-not $newPath.Contains('%'))) {
            [Microsoft.Win32.RegistryValueKind]::String
        } else {
            [Microsoft.Win32.RegistryValueKind]::ExpandString
        }
        $regKey.SetValue('Path', $newPath, $writeKind)
        Send-OlemEnvSettingChange
        return $true
    } catch {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $pathEntries = if ($userPath) { $userPath -split ';' } else { @() }
        if (-not ($pathEntries | Where-Object { (Normalize-OlemPathEntry $_) -ieq $normTarget })) {
            $cleanTail = if ($userPath) { $userPath.Trim().TrimStart(';') } else { '' }
            $newUserPath = if ($cleanTail) { "$normTarget;$cleanTail" } else { $normTarget }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            return $true
        }
        return $false
    } finally {
        if ($regKey) { $regKey.Dispose() }
    }
}

# Step 1: Resolve host selection before downloading/modifying disk
$SelectedHosts = ''
if (-not $IsNoSetup) {
    if ($Hosts) {
        $norm = Resolve-OlemExplicitHosts -RawHosts $Hosts
        if ($norm -eq 'NONE') {
            $IsNoSetup = $true
        } else {
            $SelectedHosts = $norm
            Write-OlemLog "Target hosts specified: $SelectedHosts"
        }
    } else {
        $detectedItems = Get-OlemDetectedHosts
        if ((-not $IsYes) -and (Test-OlemInteractiveConsole)) {
            $picked = Show-OlemHostSelector -HostItems $detectedItems -ActiveMode $DisplayMode
            if ($null -eq $picked) {
                exit 0
            }
            $SelectedHosts = $picked
        } else {
            $SelectedHosts = (($detectedItems | Where-Object { $_.Detected } | ForEach-Object { $_.Id }) -join ',')
            if ($SelectedHosts) {
                Write-OlemLog "Detected hosts (non-interactive): $SelectedHosts"
            } else {
                Write-OlemLog 'No supported AI coding tools detected (non-interactive); will install binary only.'
            }
        }
    }
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("olem-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    if ($LocalArchive) {
        if (-not (Test-Path -LiteralPath $LocalArchive)) {
            throw "Local archive not found: $LocalArchive"
        }
        $ZipPath = $LocalArchive
        $ShaCandidate = "$LocalArchive.sha256"
        if (Test-Path -LiteralPath $ShaCandidate) {
            $Expected = ((Get-Content -LiteralPath $ShaCandidate -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
            $Actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($Expected -ne $Actual) {
                throw "SHA-256 mismatch for $ZipPath (expected $Expected, got $Actual)"
            }
            Write-OlemLog "Verified SHA-256 checksum ($Actual)"
        }
    } else {
        $Target = Get-OlemTargetTriple
        $Tag = if ($Version -eq 'latest') {
            Resolve-LatestTag -RepoSlug $Repo
        } elseif ($Version.StartsWith('v')) {
            $Version
        } else {
            "v$Version"
        }

        $ZipName = "olem-$Tag-$Target.zip"
        $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
        $ZipPath = Join-Path $TmpDir $ZipName
        $ShaPath = Join-Path $TmpDir "$ZipName.sha256"

        Write-OlemLog "Downloading $ZipName from $Repo ($Tag)..."
        Invoke-WebRequest -Uri "$BaseUrl/$ZipName" -OutFile $ZipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$BaseUrl/$ZipName.sha256" -OutFile $ShaPath -UseBasicParsing

        $Expected = ((Get-Content -LiteralPath $ShaPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
        $Actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if (-not $Expected -or ($Expected -ne $Actual)) {
            throw "SHA-256 verification failed! Expected $Expected, got $Actual"
        }
        Write-OlemLog "Verified SHA-256 checksum ($Actual)"
    }

    $ExtractDir = Join-Path $TmpDir 'extract'
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractDir -Force

    $BinItem = Get-ChildItem -Path $ExtractDir -Filter 'olem.exe' -Recurse | Select-Object -First 1
    if (-not $BinItem) {
        throw "Extracted archive did not contain olem.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestBin = Join-Path $InstallDir 'olem.exe'
    $StageBin = Join-Path $InstallDir (".olem-tmp-" + $PID + "." + [DateTime]::UtcNow.Ticks + ".exe")
    $BackupBin = "$DestBin.old.$PID.$([DateTime]::UtcNow.Ticks)"
    Copy-Item -LiteralPath $BinItem.FullName -Destination $StageBin -Force
    $HadExisting = Test-Path -LiteralPath $DestBin
    if ($HadExisting) {
        Move-Item -LiteralPath $DestBin -Destination $BackupBin -Force
    }
    try {
        Move-Item -LiteralPath $StageBin -Destination $DestBin -Force
    } catch {
        if ($HadExisting -and (Test-Path -LiteralPath $BackupBin) -and (-not (Test-Path -LiteralPath $DestBin))) {
            Move-Item -LiteralPath $BackupBin -Destination $DestBin -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $StageBin) {
            Remove-Item -LiteralPath $StageBin -Force -ErrorAction SilentlyContinue
        }
        throw
    }
    if (Test-Path -LiteralPath $BackupBin) {
        Remove-Item -LiteralPath $BackupBin -Force -ErrorAction SilentlyContinue
    }
    Get-ChildItem -LiteralPath $InstallDir -Filter 'olem.exe.old*' -File -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }

    $NormInstallDir = Normalize-OlemPathEntry $InstallDir
    $WasInCurrentPath = [bool](($env:Path -split ';') | Where-Object { (Normalize-OlemPathEntry $_) -ieq $NormInstallDir })
    $AddedToUserPath = Add-OlemToUserPath $InstallDir
    if ($AddedToUserPath) {
        Write-OlemLog "Added '$InstallDir' to User PATH."
    }
    if (-not $WasInCurrentPath) {
        $env:Path = "$InstallDir;$env:Path"
    }

    $VerOut = & $DestBin --version
    if ($LASTEXITCODE -ne 0) {
        throw "Installed binary verification failed (`"$DestBin --version`" exited with code $LASTEXITCODE)"
    }
    Write-OlemLog "Installed $VerOut -> $DestBin"

    if (-not $IsNoSetup) {
        if ($SelectedHosts) {
            Write-OlemLog "Configuring selected host(s): $SelectedHosts (mode=$DisplayMode)..."
            $env:OLEM_INSTALL_DIR = $InstallDir
            $SetupArgs = @('setup', '--binary', $DestBin, '--host', $SelectedHosts)
            if ($Mode) { $SetupArgs += @('--mode', $Mode) }
            & $DestBin @SetupArgs
            if ($LASTEXITCODE -ne 0) {
                throw "Host configuration failed (`"olem setup`" exited with code $LASTEXITCODE)"
            }
        } else {
            Write-OlemLog "Skipped host configuration. Run 'olem setup' anytime to interactively select AI coding tools."
        }
    }

    if ($AddedToUserPath) {
        Write-OlemLog "Open a new terminal (CMD / PowerShell) for 'olem' to be available in PATH (already active in this PowerShell window)."
    } elseif (-not $WasInCurrentPath) {
        Write-OlemLog "Note: '$InstallDir' is in Windows User PATH; open a new terminal if other CMD / PowerShell windows still cannot find 'olem'."
    }
} finally {
    if (Test-Path -LiteralPath $TmpDir) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
