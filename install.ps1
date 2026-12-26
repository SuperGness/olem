# Olem One-Command Installer for Windows (PowerShell 5.1+ / pwsh 7+)
# Usage:
#   irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
#   $env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex
#   $env:OLEM_HOSTS='agy,claude'; irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex

param(
    [string]$Version = $(if ($env:OLEM_VERSION) { $env:OLEM_VERSION } else { 'latest' }),
    [string]$Repo = $(if ($env:OLEM_REPO) { $env:OLEM_REPO } else { 'SuperGness/olem' }),
    [ValidateNotNullOrEmpty()][string]$InstallDir = $(if ($env:OLEM_INSTALL_DIR) {
        $env:OLEM_INSTALL_DIR
    } elseif ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'olem\bin'
    } else {
        Join-Path $HOME '.local\bin'
    }),
    [string]$Mode = $env:OLEM_MODE,
    [ValidateNotNullOrEmpty()][string]$Hosts = $(if ($env:OLEM_HOSTS) { $env:OLEM_HOSTS } elseif ($env:OLEM_HOST) { $env:OLEM_HOST } else { '' }),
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
DeepSeek Harness, Pi Coding Agent, CodeBuddy, Kimi Code, Qoder) and lets you
choose which ones to configure globally.

Parameters:
  -Version <vX.Y.Z|latest>   Release version to install (default: latest)
  -Repo <owner/repo>         GitHub repository (default: SuperGness/olem)
  -InstallDir <dir>          Target directory for olem.exe
  -Mode <lite|full>          Mode passed to ``olem setup`` (default: saved mode or full)
  -Hosts <list>              Comma-separated hosts without prompting
                             (agy,claude,codex,dsh,pi,codebuddy,kimi,qoder, all, or none)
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
if ($Mode -and $Mode -cnotin @('lite', 'full')) {
    throw "Unknown mode '$Mode'. Expected lite or full."
}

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

function Get-OlemHostItem($Id, $Name, $Root, $Rules, [bool]$Configured, $ExtraPath, $ExtraCommand) {
    $signals = @()
    foreach ($path in (@($Root) + $ExtraPath)) {
        if ($path -and (Test-Path -LiteralPath $path)) { $signals += Format-OlemHomePath $path }
    }
    if ($Id -ne 'codebuddy') {
        $command = Find-OlemHostCommand $Id $ExtraCommand
        if ($command) { $signals += Format-OlemHomePath $command }
    }
    $detected = $signals.Count -gt 0 -or $Configured
    [pscustomobject]@{
        Id                = $Id
        Name              = $Name
        Detected          = $detected
        Configured        = $Configured
        ConfiguredVersion = if ($Configured) { Get-OlemManagedVersion (Join-Path $Root $Rules) }
        Signals           = $signals
        Checked           = $detected
    }
}

function Test-OlemMcpEntry($Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    $raw = [IO.File]::ReadAllText($Path)
    return $raw.Contains('"mcpServers"') -and $raw.Contains('"olem"')
}

function Find-OlemHostCommand($Id, $ExtraCommand) {
    $commands = if ($ExtraCommand) { @($ExtraCommand, $Id) } else { @($Id) }
    foreach ($name in $commands) {
        if (Get-Command $name -CommandType Application,ExternalScript -ErrorAction SilentlyContinue) { return $name }
    }
    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    $appData = if ($env:APPDATA) { $env:APPDATA } else { Join-Path $HOME 'AppData\Roaming' }
    $dirs = @(switch ($Id) {
        'agy' { Join-Path $localAppData 'agy\bin' }
        'codex' {
            $env:CODEX_INSTALL_DIR
            Join-Path $localAppData 'Programs\OpenAI\Codex\bin'
            $data = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
            Join-Path $data 'packages\standalone\current\bin'
        }
        'pi' {
            $env:PI_MANAGED_BIN_DIR
            $env:PI_NPM_INSTALL_PREFIX
            if ($env:PI_MANAGED_INSTALL_ROOT) {
                Join-Path (Split-Path $env:PI_MANAGED_INSTALL_ROOT -Parent) 'bin'
            }
            if ($env:PI_CODING_AGENT_DIR) { "$env:PI_CODING_AGENT_DIR\bin" } else { "$HOME\.pi\agent\bin" }
        }
        'kimi' {
            if ($env:KIMI_INSTALL_DIR) { "$env:KIMI_INSTALL_DIR\bin" } else { "$HOME\.kimi-code\bin" }
        }
    })
    $dirs += @($env:NPM_CONFIG_PREFIX, (Join-Path $appData 'npm'), "$HOME\.local\bin", "$HOME\scoop\shims")
    foreach ($scope in 'User', 'Machine') {
        $dirs += [Environment]::GetEnvironmentVariable('Path', $scope) -split ';'
    }
    foreach ($dir in $dirs) {
        if (!$dir) { continue }
        $dir = $dir.Trim('"')
        if (![IO.Path]::IsPathRooted($dir)) { continue }
        foreach ($name in $commands) {
            foreach ($suffix in '.exe', '.cmd', '.bat', '.com') {
                $path = [IO.Path]::Combine($dir, "$name$suffix")
                if ([IO.File]::Exists($path)) { return $path }
            }
        }
    }
}

function Get-OlemInstallLocations($Products) {
    foreach ($hive in 'CurrentUser', 'LocalMachine') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, 'Registry64')
        try {
            foreach ($id in $Products) {
                $path = if ($id.EndsWith('_is1')) {
                    "Software\Microsoft\Windows\CurrentVersion\Uninstall\$id"
                } else { "Software\$id" }
                $key = $base.OpenSubKey($path)
                if (!$key) { continue }
                try { $key.GetValue('InstallLocation') } finally { $key.Dispose() }
            }
        } finally { $base.Dispose() }
    }
}

function Find-OlemApplication($Names, $Products) {
    foreach ($dir in (Get-OlemInstallLocations $Products)) {
        if (![IO.Path]::IsPathRooted($dir)) { continue }
        foreach ($name in $names) {
            $exe = [IO.Path]::Combine($dir, "$name.exe")
            if ([IO.File]::Exists($exe)) { return $exe }
        }
    }
    $localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME 'AppData\Local' }
    foreach ($root in @( (Join-Path $localAppData 'Programs'), $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (!$root) { continue }
        foreach ($name in $names) {
            $exe = [IO.Path]::Combine($root, $name, "$name.exe")
            if ([IO.File]::Exists($exe)) { return $exe }
        }
    }
}

function Get-OlemDetectedHosts {
    $agy = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $HOME '.gemini' }
    $plugin = Join-Path $agy 'config\plugins\olem'
    $mcp = Join-Path $plugin 'mcp_config.json'
    $active = (Test-Path -LiteralPath (Join-Path $plugin 'plugin.json')) -and
        (Test-Path -LiteralPath $mcp -PathType Leaf) -and [IO.File]::ReadAllText($mcp).Contains('"olem"')
    $agyApp = Find-OlemApplication @('Antigravity', 'Antigravity IDE') @(
        '121a0be4-63bd-531e-acf8-fc3924c7e984',
        '{AA73B3E3-C6C8-45C8-B1DC-4AE56C751432}_is1', '{057BEF68-E891-4AD8-871C-3C9893C9F8A7}_is1'
    )
    Get-OlemHostItem agy 'Google Antigravity' $agy 'config\plugins\olem\rules\AGENTS.md' $active $agyApp

    $claude = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
    $json = if ($env:CLAUDE_CONFIG_DIR) { Join-Path $claude '.claude.json' } else { Join-Path $HOME '.claude.json' }
    Get-OlemHostItem claude 'Claude Code' $claude 'CLAUDE.md' (Test-OlemMcpEntry $json) $json

    $codex = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
    $toml = Join-Path $codex 'config.toml'
    $active = (Test-Path -LiteralPath $toml -PathType Leaf) -and [IO.File]::ReadAllText($toml) -match '\[mcp_servers\.olem\]'
    Get-OlemHostItem codex 'Codex CLI' $codex 'AGENTS.md' $active

    $dsh = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
    $profiles = Join-Path $dsh 'profiles'
    $active = $false
    if (Test-Path -LiteralPath $profiles -PathType Container) {
        foreach ($dir in [IO.Directory]::EnumerateDirectories($profiles)) {
            $patch = Join-Path $dir 'cordis.patch.yml'
            if ([IO.File]::Exists($patch) -and [IO.File]::ReadAllText($patch).Contains('mcp-olem')) {
                $active = $true
                break
            }
        }
    }
    $dshApp = Find-OlemApplication 'DeepSeek Harness' '1bf39983-50d0-5fe0-9ef4-cece76f67c5e'
    Get-OlemHostItem dsh 'DeepSeek Harness (dsh)' $dsh 'AGENTS.md' $active $dshApp

    $pi = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME '.pi\agent' }
    $extension = Join-Path $pi 'extensions\olem.ts'
    $active = (Test-OlemMcpEntry (Join-Path $pi 'mcp.json')) -or
        ([IO.File]::Exists($extension) -and [IO.File]::ReadAllText($extension).StartsWith('// OLEM_MANAGED_EXTENSION'))
    Get-OlemHostItem pi 'Pi Coding Agent' $pi 'AGENTS.md' $active

    # The CodeBuddy CN product IDs end in two closing braces.
    $codebuddy = Find-OlemApplication @('CodeBuddy', 'CodeBuddy CN', 'WorkBuddy Code', 'WorkBuddy Code CN') @(
        '{CC6B787D-37A0-49E8-AE24-8559A032BE0C}_is1', '{76543210-DCBA-9876-5432-10FEDCBA9876}}_is1',
        '{D77B7E06-80BA-4137-BCF4-654B95CCEBC5}_is1', '{98765432-FEDC-BA98-7654-3210FEDCBA98}}_is1'
    )
    $qoder = Find-OlemApplication @('Qoder', 'Qoder CN', 'Qoder IDE', 'Qoder CN IDE') @(
        '14d8c5cd-3d3a-5fb8-8746-849118a754ce', 'f160a86b-5726-553b-9fff-d78743c4373f',
        '{943D6004-554E-4B49-A1D5-52F999A1B3C9}_is1', '{1E3C56D8-2ED2-406D-ABCF-423258E2D1AB}_is1',
        '{5D8EA147-6C69-472E-B958-C37C7EFE95A2}_is1', '{BC6ADD90-08CA-4DB6-BA20-880304768E9F}_is1'
    )
    $buddy = @(Get-ChildItem -Path "$env:APPDATA\JetBrains\*\plugins\coding-copilot-jetbrains\lib\*.jar" -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $kimi = if ($env:KIMI_CODE_HOME) { $env:KIMI_CODE_HOME } else { Join-Path $HOME '.kimi-code' }
    $kimiExtension = @()
    $extensionDirs = @("$HOME\.vscode\extensions", "$HOME\.vscode-insiders\extensions")
    if ($env:VSCODE_EXTENSIONS) { $extensionDirs += $env:VSCODE_EXTENSIONS }
    if ($env:VSCODE_PORTABLE) { $extensionDirs += Join-Path $env:VSCODE_PORTABLE 'extensions' }
    foreach ($extensions in $extensionDirs) {
        if (![IO.Path]::IsPathRooted($extensions) -or ![IO.Directory]::Exists($extensions)) { continue }
        foreach ($dir in [IO.Directory]::EnumerateDirectories($extensions)) {
            $name = [IO.Path]::GetFileName($dir)
            if ($name -notmatch '^(tencent-cloud\.coding-copilot|moonshot-ai\.kimi-code)(-\d.*)?$') { continue }
            $manifest = Join-Path $dir 'package.json'
            if (![IO.File]::Exists($manifest)) { continue }
            if ($Matches[1] -eq 'tencent-cloud.coding-copilot') { $buddy += $manifest } else { $kimiExtension += $manifest }
        }
    }
    Get-OlemHostItem codebuddy 'CodeBuddy' $codebuddy $null $false $buddy
    Get-OlemHostItem kimi 'Kimi Code' $kimi $null $false $kimiExtension
    Get-OlemHostItem qoder 'Qoder' $qoder $null $false $null 'qodercli'
}

function Resolve-OlemExplicitHosts([string]$RawHosts) {
    $lower = ($RawHosts -replace '\s+', '').ToLowerInvariant()
    if ($lower -eq 'none') { return 'NONE' }
    if ($lower -eq 'all') { return 'all' }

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
            'codebuddy'   { 'codebuddy' }
            'kimi'        { 'kimi' }
            'qoder'       { 'qoder' }
            default       { throw "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, codebuddy, kimi, qoder, all, none." }
        }
        if (-not $resolved.Contains($mapped)) {
            $resolved.Add($mapped)
        }
    }
    if (-not $resolved.Count) { throw 'Empty host list. Use -Hosts none to install only the binary.' }
    return ($resolved -join ',')
}

function Write-OlemPart([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color -NoNewline
}

function Clear-OlemLineTail {
    try {
        $room = [Console]::BufferWidth - 1 - [Console]::CursorLeft
        if ($room -gt 0) { Write-Host (' ' * $room) -NoNewline }
    } catch {
        # Console dimensions may be unavailable in embedded terminals.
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

            Write-OlemPart '*  ' 'Cyan'
            Write-OlemPart 'Olem Installer ' 'White'
            Write-OlemPart "(mode=$ActiveMode)" 'DarkGray'
            Clear-OlemLineTail

            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart 'Select AI coding tools to configure globally:' 'White'
            Clear-OlemLineTail

            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart 'Up/Down move · Space toggle · a all · d detected · Enter install · q cancel' 'DarkGray'
            Clear-OlemLineTail

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail

            for ($i = 0; $i -lt $HostItems.Count; $i++) {
                $item = $HostItems[$i]
                $isActive = ($i -eq $cursor)
                $ptr = if ($isActive) { '>' } else { ' ' }
                $box = if ($item.Checked) { '[x]' } else { '[ ]' }
                $paddedName = $item.Name.PadRight(24)

                Write-OlemPart '|  ' 'Cyan'
                Write-OlemPart "$ptr " $(if ($isActive) { 'Cyan' } else { 'Gray' })
                Write-OlemPart "$box " $(if ($item.Checked) { 'Green' } else { 'DarkGray' })
                Write-OlemPart "$paddedName " $(if ($isActive) { 'White' } else { 'Gray' })

                if ($item.Detected) {
                    Write-OlemPart 'detected' 'Green'
                    if ($item.Signals.Count) {
                        $signals = ($item.Signals | Select-Object -First 2) -join ', '
                        Write-OlemPart " ($signals)" 'DarkGray'
                    }
                } else {
                    Write-OlemPart 'not detected' 'DarkGray'
                }
                if ($item.Configured) {
                    $suffix = if ($item.ConfiguredVersion) { " v$($item.ConfiguredVersion)" }
                    Write-OlemPart " · configured$suffix" 'Cyan'
                }
                Clear-OlemLineTail
            }

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail

            $checkedCount = @($HostItems | Where-Object { $_.Checked }).Count
            $detectedCount = @($HostItems | Where-Object { $_.Detected }).Count
            Write-OlemPart '\  ' 'Cyan'
            if ($checkedCount -gt 0) {
                Write-OlemPart "$checkedCount selected" 'Green'
                Write-OlemPart ' — press Enter to install' 'DarkGray'
            } elseif ($detectedCount -gt 0) {
                Write-OlemPart '0 selected — press Space to toggle, or Enter for binary-only' 'DarkGray'
            } else {
                Write-OlemPart 'No tools auto-detected — Space to check, or Enter for binary-only' 'DarkGray'
            }
            Clear-OlemLineTail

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
            if ($key.Key -eq [ConsoleKey]::Enter) { break }
            switch -Regex ($key.Key.ToString()) {
                '^(UpArrow|K)$' { $cursor = ($cursor + $HostItems.Count - 1) % $HostItems.Count }
                '^(DownArrow|J)$' { $cursor = ($cursor + 1) % $HostItems.Count }
                '^A$' {
                    foreach ($it in $HostItems) { $it.Checked = $checkedCount -ne $HostItems.Count }
                }
                '^D$' {
                    foreach ($it in $HostItems) { $it.Checked = $it.Detected }
                }
                '^(D|NumPad)([1-8])$' {
                    $cursor = [int]$Matches[2] - 1
                    $HostItems[$cursor].Checked = -not $HostItems[$cursor].Checked
                }
                '^Spacebar$' { $HostItems[$cursor].Checked = -not $HostItems[$cursor].Checked }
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
    $resp = Invoke-RestMethod -Uri $apiUrl -Headers $headers -TimeoutSec 30
    if ($resp.tag_name -notmatch '^v[0-9]') {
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
    } elseif (-not $IsYes -and -not $Mode -and (Test-Path -LiteralPath (Join-Path $InstallDir 'olem.exe') -PathType Leaf)) {
        # An in-place upgrade must not enroll newly detected hosts.
        $SelectedHosts = 'existing'
    } else {
        if ((-not $IsYes) -and (Test-OlemInteractiveConsole)) {
            $detectedItems = Get-OlemDetectedHosts
            $picked = Show-OlemHostSelector -HostItems $detectedItems -ActiveMode $DisplayMode
            if ($null -eq $picked) {
                exit 0
            }
            $SelectedHosts = $picked
        } else {
            # Use the same client detection as direct CLI setup.
            $SelectedHosts = 'detected'
        }
    }
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("olem-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

$StageBin = $null
try {
    if ($FromArchive) {
        $ZipPath = (Resolve-Path -LiteralPath $FromArchive).ProviderPath
        $ShaPath = "$ZipPath.sha256"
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
        Invoke-WebRequest -Uri "$BaseUrl/$ZipName" -OutFile $ZipPath -UseBasicParsing -TimeoutSec 300
        Invoke-WebRequest -Uri "$BaseUrl/$ZipName.sha256" -OutFile $ShaPath -UseBasicParsing -TimeoutSec 30
    }

    if (-not $FromArchive -or (Test-Path -LiteralPath $ShaPath)) {
        $Expected = ([IO.File]::ReadAllText($ShaPath).Trim() -split '\s+')[0].ToLowerInvariant()
        $Actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Expected -ne $Actual) {
            throw "SHA-256 mismatch for $ZipPath (expected $Expected, got $Actual)"
        }
        Write-OlemLog "Verified SHA-256 checksum ($Actual)"
    }

    $ExtractDir = Join-Path $TmpDir 'extract'
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractDir -Force

    $BinItem = Get-ChildItem -LiteralPath $ExtractDir -Filter 'olem.exe' -File -Recurse | Select-Object -First 1
    if (-not $BinItem) {
        throw "Extracted archive did not contain olem.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestBin = Join-Path $InstallDir 'olem.exe'
    $StageBin = Join-Path $InstallDir (".olem-tmp-" + $PID + "." + [DateTime]::UtcNow.Ticks + ".exe")
    $BackupBin = "$DestBin.old.$PID.$([DateTime]::UtcNow.Ticks)"
    Copy-Item -LiteralPath $BinItem.FullName -Destination $StageBin -Force
    $VerOut = & $StageBin --version
    if ($LASTEXITCODE -ne 0 -or $VerOut -isnot [string] -or $VerOut -notmatch '^olem [0-9]') {
        throw "Cannot verify the extracted olem.exe (exit=$LASTEXITCODE, version=$VerOut). Existing installation unchanged."
    }
    if (-not $FromArchive -and $VerOut -cne "olem $($Tag.Substring(1))") {
        throw "Expected $Tag, got $VerOut. Existing installation unchanged."
    }
    if (Test-Path -LiteralPath $DestBin -PathType Container) {
        throw "Expected a binary path, found a directory: $DestBin"
    }
    $HadExisting = Test-Path -LiteralPath $DestBin
    if ($HadExisting) { Move-Item -LiteralPath $DestBin -Destination $BackupBin }
    try {
        Move-Item -LiteralPath $StageBin -Destination $DestBin
    } catch {
        if ($HadExisting -and -not (Test-Path -LiteralPath $DestBin)) {
            Move-Item -LiteralPath $BackupBin -Destination $DestBin
        }
        throw
    }
    # Keep unrelated user backups and rollback files owned by another active installer.
    Get-ChildItem -LiteralPath $InstallDir -Filter 'olem.exe.old.*' -File |
        Where-Object { $_.Name -match '^olem\.exe\.old\.(\d+)\.\d+$' -and
            ($Matches[1] -eq $PID -or -not (Get-Process -Id $Matches[1] -ErrorAction SilentlyContinue)) } |
        Remove-Item -Force -ErrorAction SilentlyContinue

    $NormInstallDir = Normalize-OlemPathEntry $InstallDir
    $WasInCurrentPath = [bool](($env:Path -split ';') | Where-Object { (Normalize-OlemPathEntry $_) -ieq $NormInstallDir })
    $AddedToUserPath = Add-OlemToUserPath $InstallDir
    if ($AddedToUserPath) {
        Write-OlemLog "Added '$InstallDir' to User PATH."
    }
    if (-not $WasInCurrentPath) {
        $env:Path = "$InstallDir;$env:Path"
    }

    Write-OlemLog "Installed $VerOut -> $DestBin"

    if (-not $IsNoSetup) {
        if ($SelectedHosts -eq 'existing') {
            # Older archives can predate the migrate command.
            if ((& $DestBin --help) -match '^\s+migrate\s') {
                & $DestBin migrate
                if ($LASTEXITCODE -ne 0) {
                    throw "Host migration failed with code $LASTEXITCODE. Run 'olem migrate' to retry."
                }
            } else {
                Write-OlemLog "This release lacks automatic host migration. Run 'olem setup' to refresh your hosts."
            }
        } elseif ($SelectedHosts) {
            Write-OlemLog "Configuring selected host(s): $SelectedHosts (mode=$DisplayMode)..."
            $env:OLEM_INSTALL_DIR = $InstallDir
            $SetupArgs = @('setup', '--binary', $DestBin)
            if ($SelectedHosts -in @('all', 'agy,claude,codex,dsh,pi,codebuddy,kimi,qoder')) {
                $SetupArgs += '--all'
            } elseif ($SelectedHosts -eq 'detected') {
                $SetupArgs += '--yes'
            } else {
                $SetupArgs += @('--host', $SelectedHosts)
            }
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
    if ($StageBin -and (Test-Path -LiteralPath $StageBin)) {
        Remove-Item -LiteralPath $StageBin -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $TmpDir) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
