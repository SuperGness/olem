# Olem Interactive Uninstaller for Windows (PowerShell 5.1+ / pwsh 7+)
# Usage:
#   irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex
#   $env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex
#   $env:OLEM_HOSTS='claude'; irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex

param(
    [string]$InstallDir = $(if ($env:OLEM_INSTALL_DIR) {
        $env:OLEM_INSTALL_DIR
    } elseif ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'olem\bin'
    } else {
        Join-Path $HOME '.local\bin'
    }),
    [string]$Hosts = $(if ($env:OLEM_HOSTS) { $env:OLEM_HOSTS } elseif ($env:OLEM_HOST) { $env:OLEM_HOST } else { '' }),
    [switch]$KeepBinary,
    [switch]$Purge,
    [switch]$DryRun,
    [switch]$Yes,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

if ($Help.IsPresent) {
    @"
Olem Uninstaller (Windows PowerShell)

Detects configured AI coding tools (Google Antigravity, Claude Code, Codex CLI,
DeepSeek Harness), the installed olem.exe binary, and local cache/config, then
lets you interactively check which items to remove while preserving your own
host settings.

Parameters:
  -InstallDir <dir>          Directory containing olem.exe
  -Hosts <list>              Comma-separated hosts to clean without prompting
                             (agy,claude,codex,dsh,pi, all, or none)
  -KeepBinary                Keep olem.exe; only clean host integrations
  -Purge                     Also remove verification cache and ~/.config/olem
  -DryRun                    Preview actions without modifying or deleting files
  -Yes                       Non-interactive mode: uninstall configured items directly
  -Help                      Show this help message

Environment Variables:
  OLEM_INSTALL_DIR, OLEM_HOSTS / OLEM_HOST, OLEM_YES=1,
  OLEM_KEEP_BINARY=1, OLEM_PURGE=1, OLEM_CACHE_DIR, OLEM_NON_INTERACTIVE=1
"@
    exit 0
}

$IsYes = $Yes.IsPresent -or ($env:OLEM_YES -in @('1', 'true', 'yes'))
$IsKeepBinary = $KeepBinary.IsPresent -or ($env:OLEM_KEEP_BINARY -in @('1', 'true', 'yes'))
$IsPurge = $Purge.IsPresent -or ($env:OLEM_PURGE -in @('1', 'true', 'yes'))
$IsDryRun = $DryRun.IsPresent

function Write-OlemLog([string]$Message) {
    Write-Host "[olem-uninstall] $Message"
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

function Get-OlemCacheDir {
    if ($env:OLEM_CACHE_DIR) { return $env:OLEM_CACHE_DIR }
    if ($env:LOCALAPPDATA) { return (Join-Path $env:LOCALAPPDATA 'olem\cache') }
    return (Join-Path ([System.IO.Path]::GetTempPath()) 'olem-cache')
}

function Write-OlemUtf8NoBom([string]$Path, [string]$Content) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Format-OlemDirSize([string]$DirPath) {
    if (-not (Test-Path -LiteralPath $DirPath)) { return '' }
    try {
        $bytes = (Get-ChildItem -LiteralPath $DirPath -Recurse -File -ErrorAction SilentlyContinue |
            Measure-Object -Property Length -Sum).Sum
        if (-not $bytes) { return '0 B' }
        if ($bytes -ge 1GB) { return ('{0:N1} GB' -f ($bytes / 1GB)) }
        if ($bytes -ge 1MB) { return ('{0:N1} MB' -f ($bytes / 1MB)) }
        if ($bytes -ge 1KB) { return ('{0:N0} KB' -f ($bytes / 1KB)) }
        return "$bytes B"
    } catch {
        return ''
    }
}

$script:OlemBin = ''
$script:BinKind = 'none'
$script:BinPath = ''
$script:CacheDir = Get-OlemCacheDir
$script:ConfigDir = Join-Path $HOME '.config\olem'

function Get-OlemUninstallItems {
    $items = @()

    # 1. Google Antigravity
    $agyRoot = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $HOME '.gemini' }
    $agyPlugin = Join-Path $agyRoot 'config\plugins\olem'
    $agyPresent = Test-Path -LiteralPath $agyPlugin
    $agyVer = if ($agyPresent) { Get-OlemManagedVersion (Join-Path $agyPlugin 'rules\AGENTS.md') } else { $null }
    $items += [pscustomobject]@{
        Id             = 'agy'
        Name           = 'Google Antigravity'
        Present        = $agyPresent
        Version        = $agyVer
        Info           = if ($agyPresent) { Format-OlemHomePath $agyRoot } else { '' }
        DefaultChecked = $agyPresent
        Checked        = $agyPresent
    }

    # 2. Claude Code
    $claudeDir = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
    $claudeJson = Join-Path $HOME '.claude.json'
    $claudeHit = $false
    if (Test-Path -LiteralPath $claudeJson) {
        $cj = Get-Content -LiteralPath $claudeJson -Raw -ErrorAction SilentlyContinue
        if ($cj -and $cj.Contains('"mcpServers"') -and $cj.Contains('"olem"')) { $claudeHit = $true }
    }
    $claudeMd = Join-Path $claudeDir 'CLAUDE.md'
    if (-not $claudeHit -and (Test-Path -LiteralPath $claudeMd)) {
        $cm = Get-Content -LiteralPath $claudeMd -Raw -ErrorAction SilentlyContinue
        if ($cm -and $cm.Contains('<!-- OLEM_MANAGED_START -->')) { $claudeHit = $true }
    }
    $claudeSettings = Join-Path $claudeDir 'settings.json'
    if (-not $claudeHit -and (Test-Path -LiteralPath $claudeSettings)) {
        $cs = Get-Content -LiteralPath $claudeSettings -Raw -ErrorAction SilentlyContinue
        if ($cs -and ($cs -match 'mcp__olem__|hook (session-start|pre-compact|pre-tool-use|post-tool-use)')) { $claudeHit = $true }
    }
    $claudeVer = if ($claudeHit) { Get-OlemManagedVersion $claudeMd } else { $null }
    $items += [pscustomobject]@{
        Id             = 'claude'
        Name           = 'Claude Code'
        Present        = $claudeHit
        Version        = $claudeVer
        Info           = if ($claudeHit) { Format-OlemHomePath $claudeDir } else { '' }
        DefaultChecked = $claudeHit
        Checked        = $claudeHit
    }

    # 3. Codex CLI
    $codexDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
    $codexHit = $false
    $codexToml = Join-Path $codexDir 'config.toml'
    if (Test-Path -LiteralPath $codexToml) {
        $ct = Get-Content -LiteralPath $codexToml -Raw -ErrorAction SilentlyContinue
        if ($ct -and ($ct -match '\[mcp_servers\.olem\]')) { $codexHit = $true }
    }
    if (Test-Path -LiteralPath (Join-Path $codexDir 'skills\olem')) { $codexHit = $true }
    $codexAgents = Join-Path $codexDir 'AGENTS.md'
    if (-not $codexHit -and (Test-Path -LiteralPath $codexAgents)) {
        $ca = Get-Content -LiteralPath $codexAgents -Raw -ErrorAction SilentlyContinue
        if ($ca -and $ca.Contains('<!-- OLEM_MANAGED_START -->')) { $codexHit = $true }
    }
    $codexVer = if ($codexHit) { Get-OlemManagedVersion $codexAgents } else { $null }
    $items += [pscustomobject]@{
        Id             = 'codex'
        Name           = 'Codex CLI'
        Present        = $codexHit
        Version        = $codexVer
        Info           = if ($codexHit) { Format-OlemHomePath $codexDir } else { '' }
        DefaultChecked = $codexHit
        Checked        = $codexHit
    }

    # 4. DeepSeek Harness (dsh)
    $dshDir = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
    $dshHit = $false
    $dshProfiles = Join-Path $dshDir 'profiles'
    if (Test-Path -LiteralPath $dshProfiles) {
        $patches = Get-ChildItem -Path $dshProfiles -Directory -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'cordis.patch.yml' } |
            Where-Object { Test-Path -LiteralPath $_ }
        foreach ($p in $patches) {
            $pr = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue
            if ($pr -and $pr.Contains('mcp-olem')) { $dshHit = $true; break }
        }
    }
    if (Test-Path -LiteralPath (Join-Path $dshDir 'skills\olem')) { $dshHit = $true }
    $dshAgents = Join-Path $dshDir 'AGENTS.md'
    if (-not $dshHit -and (Test-Path -LiteralPath $dshAgents)) {
        $da = Get-Content -LiteralPath $dshAgents -Raw -ErrorAction SilentlyContinue
        if ($da -and $da.Contains('<!-- OLEM_MANAGED_START -->')) { $dshHit = $true }
    }
    $dshVer = if ($dshHit) { Get-OlemManagedVersion $dshAgents } else { $null }
    $items += [pscustomobject]@{
        Id             = 'dsh'
        Name           = 'DeepSeek Harness (dsh)'
        Present        = $dshHit
        Version        = $dshVer
        Info           = if ($dshHit) { Format-OlemHomePath $dshDir } else { '' }
        DefaultChecked = $dshHit
        Checked        = $dshHit
    }

    # 5. Pi Coding Agent
    $piDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME '.pi\agent' }
    $piHit = $false
    $piMcp = Join-Path $piDir 'mcp.json'
    if (Test-Path -LiteralPath $piMcp) {
        $pm = Get-Content -LiteralPath $piMcp -Raw -ErrorAction SilentlyContinue
        if ($pm -and $pm.Contains('"mcpServers"') -and $pm.Contains('"olem"')) { $piHit = $true }
    }
    $piAgents = Join-Path $piDir 'AGENTS.md'
    if (-not $piHit -and (Test-Path -LiteralPath $piAgents)) {
        $pa = Get-Content -LiteralPath $piAgents -Raw -ErrorAction SilentlyContinue
        if ($pa -and $pa.Contains('<!-- OLEM_MANAGED_START -->')) { $piHit = $true }
    }
    $piExt = Join-Path $piDir 'extensions\olem.ts'
    if (-not $piHit -and (Test-Path -LiteralPath $piExt)) {
        $pe = Get-Content -LiteralPath $piExt -Raw -ErrorAction SilentlyContinue
        if ($pe -and $pe.Contains('OLEM_MANAGED_EXTENSION')) { $piHit = $true }
    }
    $piVer = if ($piHit) { Get-OlemManagedVersion $piAgents } else { $null }
    $items += [pscustomobject]@{
        Id             = 'pi'
        Name           = 'Pi Coding Agent'
        Present        = $piHit
        Version        = $piVer
        Info           = if ($piHit) { Format-OlemHomePath $piDir } else { '' }
        DefaultChecked = $piHit
        Checked        = $piHit
    }

    # 6. Olem Binary
    $candidateExe = Join-Path $InstallDir 'olem.exe'
    $binPresent = $false
    $binVer = $null
    $binInfo = ''
    $binDefault = $false
    if (Test-Path -LiteralPath $candidateExe) {
        $script:BinPath = $candidateExe
        $script:OlemBin = $candidateExe
        $script:BinKind = 'standalone'
        $binPresent = $true
        $binDefault = -not $IsKeepBinary
        $binInfo = Format-OlemHomePath $candidateExe
        try {
            $verLine = (& $candidateExe --version 2>$null | Select-Object -First 1)
            if ($verLine) { $binVer = ($verLine.Trim() -split '\s+')[-1] }
        } catch {}
    } else {
        $cmd = Get-Command olem -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) {
            $src = $cmd.Source
            $script:BinPath = $src
            $script:OlemBin = $src
            $binPresent = $true
            if ($src -like '*node_modules*' -or $src -like '*npm*' -or $src -like '*.cmd' -or $src -like '*.ps1') {
                $script:BinKind = 'npm'
                $binInfo = 'npm (npm uninstall -g @olemer/cli)'
                $binDefault = $false
            } else {
                $script:BinKind = 'standalone'
                $binInfo = Format-OlemHomePath $src
                $binDefault = -not $IsKeepBinary
            }
            try {
                $verLine = (& $src --version 2>$null | Select-Object -First 1)
                if ($verLine) { $binVer = ($verLine.Trim() -split '\s+')[-1] }
            } catch {}
        }
    }
    $items += [pscustomobject]@{
        Id             = 'binary'
        Name           = 'Olem Binary'
        Present        = $binPresent
        Version        = $binVer
        Info           = $binInfo
        DefaultChecked = $binDefault
        Checked        = $binDefault
    }

    # 7. Cache & Global Config
    $cacheParts = @()
    if (Test-Path -LiteralPath $script:CacheDir) {
        $sz = Format-OlemDirSize $script:CacheDir
        $cacheParts += if ($sz) { "cache $sz" } else { 'cache' }
    }
    if (Test-Path -LiteralPath $script:ConfigDir) {
        $cacheParts += '~/.config/olem'
    }
    $cachePresent = ($cacheParts.Count -gt 0)
    $cacheDefault = $cachePresent -and $IsPurge
    $items += [pscustomobject]@{
        Id             = 'cache'
        Name           = 'Cache & Global Config'
        Present        = $cachePresent
        Version        = $null
        Info           = ($cacheParts -join ', ')
        DefaultChecked = $cacheDefault
        Checked        = $cacheDefault
    }

    return $items
}

function Apply-OlemExplicitHosts([object[]]$Items, [string]$RawHosts) {
    $lower = ($RawHosts -replace '\s+', '').ToLowerInvariant()
    for ($i = 0; $i -lt 5; $i++) { $Items[$i].Checked = $false }
    if ($lower -eq 'none') { return }
    if ($lower -eq 'all') {
        for ($i = 0; $i -lt 5; $i++) { $Items[$i].Checked = $true }
        return
    }
    foreach ($tok in ($lower -split ',')) {
        if (-not $tok) { continue }
        switch ($tok) {
            'agy'         { $Items[0].Checked = $true }
            'antigravity' { $Items[0].Checked = $true }
            'claude'      { $Items[1].Checked = $true }
            'claude-code' { $Items[1].Checked = $true }
            'codex'       { $Items[2].Checked = $true }
            'dsh'         { $Items[3].Checked = $true }
            'deepseek'    { $Items[3].Checked = $true }
            'pi'          { $Items[4].Checked = $true }
            default       { throw "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, all, none." }
        }
    }
}

function Write-OlemPart([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color -NoNewline
}

function Clear-OlemLineTail([int]$PrintedLength) {
    try {
        $width = [Console]::BufferWidth - 1
        if ($width -gt $PrintedLength) {
            Write-Host (' ' * ($width - $PrintedLength)) -NoNewline
        }
    } catch {}
    Write-Host ''
}

function Show-OlemUninstallSelector([object[]]$Items) {
    $cursor = 0
    for ($i = 0; $i -lt $Items.Count; $i++) {
        if ($Items[$i].Checked) { $cursor = $i; break }
    }

    $totalLines = $Items.Count + 6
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

            $dryTag = if ($IsDryRun) { ' · dry-run' } else { '' }
            $sub = "(preserves user host configs$dryTag)"
            Write-OlemPart '*  ' 'Cyan'
            Write-OlemPart 'Olem Uninstaller ' 'White'
            Write-OlemPart $sub 'DarkGray'
            Clear-OlemLineTail (3 + 17 + $sub.Length)

            $l2 = 'Select components to uninstall:'
            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart $l2 'White'
            Clear-OlemLineTail (3 + $l2.Length)

            $l3 = 'Up/Down move · Space toggle · a all · d installed · Enter remove · q cancel'
            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart $l3 'DarkGray'
            Clear-OlemLineTail (3 + $l3.Length)

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail 1

            for ($i = 0; $i -lt $Items.Count; $i++) {
                $it = $Items[$i]
                $isActive = ($i -eq $cursor)
                $ptr = if ($isActive) { '>' } else { ' ' }
                $box = if ($it.Checked) { '[x]' } else { '[ ]' }
                $padded = $it.Name.PadRight(24)

                Write-OlemPart '|  ' 'Cyan'
                Write-OlemPart "$ptr " $(if ($isActive) { 'Cyan' } else { 'Gray' })
                Write-OlemPart "$box " $(if ($it.Checked) { 'Yellow' } else { 'DarkGray' })
                Write-OlemPart "$padded " $(if ($isActive) { 'White' } else { 'Gray' })

                $metaLen = 0
                if ($it.Present) {
                    $statusWord = if ($i -lt 5) {
                        if ($it.Version) { "configured v$($it.Version)" } else { 'configured' }
                    } elseif ($i -eq 5) {
                        if ($it.Version) { "installed v$($it.Version)" } else { 'installed' }
                    } else {
                        'found'
                    }
                    Write-OlemPart $statusWord 'Cyan'
                    $metaLen += $statusWord.Length
                    if ($it.Info) {
                        $inf = " ($($it.Info))"
                        Write-OlemPart $inf 'DarkGray'
                        $metaLen += $inf.Length
                    }
                } else {
                    $emptyWord = if ($i -lt 5) { 'not configured' } elseif ($i -eq 5) { 'not installed' } else { 'not found' }
                    Write-OlemPart $emptyWord 'DarkGray'
                    $metaLen += $emptyWord.Length
                }
                Clear-OlemLineTail (3 + 2 + 4 + 25 + $metaLen)
            }

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail 1

            $checkedCount = @($Items | Where-Object { $_.Checked }).Count
            $presentCount = @($Items | Where-Object { $_.Present }).Count
            if ($checkedCount -gt 0) {
                $f1 = "$checkedCount selected"
                $f2 = ' — press Enter to uninstall'
                Write-OlemPart '\  ' 'Cyan'
                Write-OlemPart $f1 'Yellow'
                Write-OlemPart $f2 'DarkGray'
                Clear-OlemLineTail (3 + $f1.Length + $f2.Length)
            } elseif ($presentCount -gt 0) {
                $f = '0 selected — Space to check an item, or Enter to exit'
                Write-OlemPart '\  ' 'Cyan'
                Write-OlemPart $f 'DarkGray'
                Clear-OlemLineTail (3 + $f.Length)
            } else {
                $f = 'No Olem installation found — press Enter to exit'
                Write-OlemPart '\  ' 'Cyan'
                Write-OlemPart $f 'DarkGray'
                Clear-OlemLineTail (3 + $f.Length)
            }

            if ($startTop -lt 0) {
                try { $startTop = [Math]::Max(0, [Console]::CursorTop - $totalLines) } catch { $startTop = 0 }
            }

            $key = [Console]::ReadKey($true)
            $isCtrlC = (($key.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and ($key.Key -eq [ConsoleKey]::C)
            if ($isCtrlC -or $key.Key -eq [ConsoleKey]::Escape -or $key.Key -eq [ConsoleKey]::Q) {
                $outcome = 'cancel'
                break
            }
            switch ($key.Key) {
                ([ConsoleKey]::UpArrow)   { $cursor = ($cursor + $Items.Count - 1) % $Items.Count }
                ([ConsoleKey]::K)         { $cursor = ($cursor + $Items.Count - 1) % $Items.Count }
                ([ConsoleKey]::DownArrow) { $cursor = ($cursor + 1) % $Items.Count }
                ([ConsoleKey]::J)         { $cursor = ($cursor + 1) % $Items.Count }
                ([ConsoleKey]::Spacebar)  { $Items[$cursor].Checked = -not $Items[$cursor].Checked }
                ([ConsoleKey]::A) {
                    $allChecked = (@($Items | Where-Object { $_.Checked }).Count -eq $Items.Count)
                    foreach ($it in $Items) { $it.Checked = -not $allChecked }
                }
                ([ConsoleKey]::D) {
                    foreach ($it in $Items) { $it.Checked = $it.DefaultChecked }
                }
                ([ConsoleKey]::D1)      { $cursor = 0; $Items[0].Checked = -not $Items[0].Checked }
                ([ConsoleKey]::NumPad1) { $cursor = 0; $Items[0].Checked = -not $Items[0].Checked }
                ([ConsoleKey]::D2)      { $cursor = 1; $Items[1].Checked = -not $Items[1].Checked }
                ([ConsoleKey]::NumPad2) { $cursor = 1; $Items[1].Checked = -not $Items[1].Checked }
                ([ConsoleKey]::D3)      { $cursor = 2; $Items[2].Checked = -not $Items[2].Checked }
                ([ConsoleKey]::NumPad3) { $cursor = 2; $Items[2].Checked = -not $Items[2].Checked }
                ([ConsoleKey]::D4)      { $cursor = 3; $Items[3].Checked = -not $Items[3].Checked }
                ([ConsoleKey]::NumPad4) { $cursor = 3; $Items[3].Checked = -not $Items[3].Checked }
                ([ConsoleKey]::D5)      { $cursor = 4; $Items[4].Checked = -not $Items[4].Checked }
                ([ConsoleKey]::NumPad5) { $cursor = 4; $Items[4].Checked = -not $Items[4].Checked }
                ([ConsoleKey]::D6)      { $cursor = 5; $Items[5].Checked = -not $Items[5].Checked }
                ([ConsoleKey]::NumPad6) { $cursor = 5; $Items[5].Checked = -not $Items[5].Checked }
                ([ConsoleKey]::D7)      { $cursor = 6; $Items[6].Checked = -not $Items[6].Checked }
                ([ConsoleKey]::NumPad7) { $cursor = 6; $Items[6].Checked = -not $Items[6].Checked }
                ([ConsoleKey]::Enter)   { $outcome = 'confirm' }
            }
            if ($key.Key -eq [ConsoleKey]::Enter) { break }
        }
    } finally {
        if ($startTop -ge 0) {
            try {
                [Console]::SetCursorPosition(0, $startTop)
                $blank = ' ' * ([Math]::Max(1, [Console]::BufferWidth - 1))
                for ($r = 0; $r -lt $totalLines; $r++) { Write-Host $blank }
                [Console]::SetCursorPosition(0, $startTop)
            } catch {}
        }
        try { [Console]::TreatControlCAsInput = $origTreatCtrlC } catch {}
        try { [Console]::CursorVisible = $origCursorVisible } catch {}
    }

    if ($outcome -eq 'cancel') {
        Write-Host 'Uninstall cancelled — no files were modified.' -ForegroundColor Yellow
        return $false
    }

    $selected = @($Items | Where-Object { $_.Checked })
    if ($selected.Count -eq 0) {
        Write-Host 'Nothing selected — no files were modified.' -ForegroundColor Cyan
        return $false
    }
    $names = ($selected | ForEach-Object { $_.Name }) -join ', '
    Write-Host "Removing: $names" -ForegroundColor Cyan
    return $true
}

function Remove-OlemManagedBlock([string]$FilePath, [string]$StartMarker, [string]$EndMarker) {
    if (-not (Test-Path -LiteralPath $FilePath)) { return }
    $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction SilentlyContinue
    if (-not $raw -or -not $raw.Contains($StartMarker)) { return }
    $pattern = '(?s)' + [regex]::Escape($StartMarker) + '.*?' + [regex]::Escape($EndMarker) + '\r?\n?'
    $updated = [regex]::Replace($raw, $pattern, '')
    if ($updated -ne $raw) {
        if ($IsDryRun) {
            Write-OlemLog "[dry-run] Would remove OLEM_MANAGED block from $FilePath"
        } else {
            Copy-Item -LiteralPath $FilePath -Destination "$FilePath.olem.bak" -Force -ErrorAction SilentlyContinue
            Write-OlemUtf8NoBom -Path $FilePath -Content $updated
            Write-OlemLog "Removed OLEM_MANAGED block from $FilePath"
        }
    }
}

function Invoke-OlemHostUninstall([string]$HostId) {
    if ($script:OlemBin -and (Test-Path -LiteralPath $script:OlemBin)) {
        $args = @('uninstall', '--global', '--host', $HostId)
        if ($IsDryRun) { $args += '--dry-run' }
        & $script:OlemBin @args
        return
    }

    # Safe fallback when olem.exe is already absent
    switch ($HostId) {
        'agy' {
            $agyRoot = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $HOME '.gemini' }
            $pluginDir = Join-Path $agyRoot 'config\plugins\olem'
            if (Test-Path -LiteralPath $pluginDir) {
                if ($IsDryRun) {
                    Write-OlemLog "[dry-run] Would remove $pluginDir"
                } else {
                    Remove-Item -LiteralPath $pluginDir -Recurse -Force
                    Write-OlemLog "Removed $pluginDir"
                }
            }
        }
        'claude' {
            $claudeDir = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
            $claudeJson = Join-Path $HOME '.claude.json'
            if (Test-Path -LiteralPath $claudeJson) {
                try {
                    $obj = Get-Content -LiteralPath $claudeJson -Raw | ConvertFrom-Json
                    if ($obj.mcpServers -and ($obj.mcpServers.PSObject.Properties.Name -contains 'olem')) {
                        if ($IsDryRun) {
                            Write-OlemLog "[dry-run] Would remove mcpServers.olem from $claudeJson"
                        } else {
                            Copy-Item -LiteralPath $claudeJson -Destination "$claudeJson.olem.bak" -Force -ErrorAction SilentlyContinue
                            $obj.mcpServers.PSObject.Properties.Remove('olem')
                            Write-OlemUtf8NoBom -Path $claudeJson -Content (($obj | ConvertTo-Json -Depth 16) + "`n")
                            Write-OlemLog "Removed mcpServers.olem from $claudeJson"
                        }
                    }
                } catch {
                    Write-OlemLog "Could not parse $claudeJson automatically; remove mcpServers.olem manually if present."
                }
            }
            Remove-OlemManagedBlock (Join-Path $claudeDir 'CLAUDE.md') '<!-- OLEM_MANAGED_START -->' '<!-- OLEM_MANAGED_END -->'
        }
        'codex' {
            $codexDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
            $codexToml = Join-Path $codexDir 'config.toml'
            if (Test-Path -LiteralPath $codexToml) {
                $raw = Get-Content -LiteralPath $codexToml -Raw -ErrorAction SilentlyContinue
                if ($raw -and ($raw -match '\[mcp_servers\.olem\]')) {
                    $cleaned = [regex]::Replace($raw, '(?ms)^\[mcp_servers\.olem\]\r?\n.*?(?=^\[|\z)', '')
                    if ($IsDryRun) {
                        Write-OlemLog "[dry-run] Would remove [mcp_servers.olem] from $codexToml"
                    } else {
                        Copy-Item -LiteralPath $codexToml -Destination "$codexToml.olem.bak" -Force -ErrorAction SilentlyContinue
                        Write-OlemUtf8NoBom -Path $codexToml -Content $cleaned
                        Write-OlemLog "Removed [mcp_servers.olem] from $codexToml"
                    }
                }
            }
            $skillDir = Join-Path $codexDir 'skills\olem'
            if (Test-Path -LiteralPath $skillDir) {
                if ($IsDryRun) { Write-OlemLog "[dry-run] Would remove $skillDir" }
                else { Remove-Item -LiteralPath $skillDir -Recurse -Force; Write-OlemLog "Removed $skillDir" }
            }
            Remove-OlemManagedBlock (Join-Path $codexDir 'AGENTS.md') '<!-- OLEM_MANAGED_START -->' '<!-- OLEM_MANAGED_END -->'
        }
        'dsh' {
            $dshDir = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
            $dshProfiles = Join-Path $dshDir 'profiles'
            if (Test-Path -LiteralPath $dshProfiles) {
                Get-ChildItem -Path $dshProfiles -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-OlemManagedBlock (Join-Path $_.FullName 'cordis.patch.yml') '# --- OLEM_MANAGED_START ---' '# --- OLEM_MANAGED_END ---'
                }
            }
            $skillDir = Join-Path $dshDir 'skills\olem'
            if (Test-Path -LiteralPath $skillDir) {
                if ($IsDryRun) { Write-OlemLog "[dry-run] Would remove $skillDir" }
                else { Remove-Item -LiteralPath $skillDir -Recurse -Force; Write-OlemLog "Removed $skillDir" }
            }
            Remove-OlemManagedBlock (Join-Path $dshDir 'AGENTS.md') '<!-- OLEM_MANAGED_START -->' '<!-- OLEM_MANAGED_END -->'
        }
        'pi' {
            $piDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME '.pi\agent' }
            $piMcp = Join-Path $piDir 'mcp.json'
            if (Test-Path -LiteralPath $piMcp) {
                try {
                    $obj = Get-Content -LiteralPath $piMcp -Raw | ConvertFrom-Json
                    if ($obj.mcpServers -and ($obj.mcpServers.PSObject.Properties.Name -contains 'olem')) {
                        if ($IsDryRun) {
                            Write-OlemLog "[dry-run] Would remove mcpServers.olem from $piMcp"
                        } else {
                            Copy-Item -LiteralPath $piMcp -Destination "$piMcp.olem.bak" -Force -ErrorAction SilentlyContinue
                            $obj.mcpServers.PSObject.Properties.Remove('olem')
                            Write-OlemUtf8NoBom -Path $piMcp -Content (($obj | ConvertTo-Json -Depth 16) + "`n")
                            Write-OlemLog "Removed mcpServers.olem from $piMcp"
                        }
                    }
                } catch {
                    Write-OlemLog "Could not parse $piMcp automatically; remove mcpServers.olem manually if present."
                }
            }
            Remove-OlemManagedBlock (Join-Path $piDir 'AGENTS.md') '<!-- OLEM_MANAGED_START -->' '<!-- OLEM_MANAGED_END -->'
            $piExt = Join-Path $piDir 'extensions\olem.ts'
            if (Test-Path -LiteralPath $piExt) {
                $pe = Get-Content -LiteralPath $piExt -Raw -ErrorAction SilentlyContinue
                if ($pe -and $pe.Contains('OLEM_MANAGED_EXTENSION')) {
                    if ($IsDryRun) { Write-OlemLog "[dry-run] Would remove $piExt" }
                    else { Remove-Item -LiteralPath $piExt -Force; Write-OlemLog "Removed $piExt" }
                }
            }
        }
    }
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

function Remove-OlemFromUserPath([string]$TargetDir) {
    $normTarget = Normalize-OlemPathEntry $TargetDir
    if (-not $normTarget) { return }

    $regKey = $null
    try {
        $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', (-not $IsDryRun))
        if (-not $regKey) { return }
        $existing = [string]$regKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if (-not $existing) { return }
        $existingKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        try {
            $existingKind = $regKey.GetValueKind('Path')
        } catch {
            $existingKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        }

        $removed = $false
        $kept = @()
        foreach ($entry in ($existing -split ';')) {
            if (-not $entry -or -not $entry.Trim()) { continue }
            $normEntry = Normalize-OlemPathEntry $entry
            $isMatch = ($normEntry -ieq $normTarget)
            if ((-not $isMatch) -and $entry.Contains('%')) {
                $expanded = Normalize-OlemPathEntry ([Environment]::ExpandEnvironmentVariables($entry))
                $isMatch = ($expanded -ieq $normTarget)
            }
            if ($isMatch) {
                $removed = $true
            } else {
                $kept += $entry
            }
        }
        if (-not $removed) { return }

        if ($IsDryRun) {
            Write-OlemLog "[dry-run] Would remove '$TargetDir' from User PATH"
        } else {
            $newPath = $kept -join ';'
            $writeKind = if ($existingKind -eq [Microsoft.Win32.RegistryValueKind]::String -and (-not $newPath.Contains('%'))) {
                [Microsoft.Win32.RegistryValueKind]::String
            } else {
                [Microsoft.Win32.RegistryValueKind]::ExpandString
            }
            $regKey.SetValue('Path', $newPath, $writeKind)
            Send-OlemEnvSettingChange
            Write-OlemLog "Removed '$TargetDir' from User PATH."
        }
    } catch {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (-not $userPath) { return }
        $entries = @($userPath -split ';' | Where-Object { $_ -and ((Normalize-OlemPathEntry $_) -ine $normTarget) })
        $newPath = $entries -join ';'
        if ($newPath -ne $userPath) {
            if ($IsDryRun) {
                Write-OlemLog "[dry-run] Would remove '$TargetDir' from User PATH"
            } else {
                [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
                Write-OlemLog "Removed '$TargetDir' from User PATH."
            }
        }
    } finally {
        if ($regKey) { $regKey.Dispose() }
    }
}

# Step 1: Detect installed Olem components
$allItems = Get-OlemUninstallItems

# Step 2: Resolve selection
if ($Hosts) {
    Apply-OlemExplicitHosts -Items $allItems -RawHosts $Hosts
    if (-not $IsYes) {
        $allItems[5].Checked = $false
        if (-not $IsPurge) { $allItems[6].Checked = $false }
    }
} elseif ((-not $IsYes) -and (Test-OlemInteractiveConsole)) {
    $proceed = Show-OlemUninstallSelector -Items $allItems
    if (-not $proceed) { exit 0 }
} else {
    $selectedNow = @($allItems | Where-Object { $_.Checked })
    if ($selectedNow.Count -eq 0) {
        Write-OlemLog 'No Olem components found to uninstall.'
        exit 0
    }
    $names = ($selectedNow | ForEach-Object { $_.Name }) -join ', '
    Write-OlemLog "Selected for uninstall (non-interactive): $names"
}

# Step 3: Clean selected host integrations FIRST (while olem.exe is still available)
for ($i = 0; $i -lt 5; $i++) {
    if ($allItems[$i].Checked) {
        Write-OlemLog "Cleaning host integration: $($allItems[$i].Name) ($($allItems[$i].Id))..."
        Invoke-OlemHostUninstall -HostId $allItems[$i].Id
    }
}

# Step 4: Remove olem.exe binary & clean User PATH if selected
if ($allItems[5].Checked) {
    switch ($script:BinKind) {
        'standalone' {
            if ($script:BinPath -and (Test-Path -LiteralPath $script:BinPath)) {
                if ($IsDryRun) {
                    Write-OlemLog "[dry-run] Would remove binary: $($script:BinPath)"
                } else {
                    try {
                        Remove-Item -LiteralPath $script:BinPath -Force -ErrorAction Stop
                        Write-OlemLog "Removed binary: $($script:BinPath)"
                    } catch {
                        $movedAside = "$($script:BinPath).old.$PID.$([DateTime]::UtcNow.Ticks)"
                        try {
                            Move-Item -LiteralPath $script:BinPath -Destination $movedAside -Force -ErrorAction Stop
                            Write-OlemLog "Binary is currently in use; moved '$($script:BinPath)' aside to '$movedAside'. Delete it after active Olem processes exit."
                        } catch {
                            throw "Failed to remove running binary '$($script:BinPath)': $($_.Exception.Message). Close running Olem/AI host processes and re-run uninstall."
                        }
                    }
                    $binParentForOld = Split-Path -Parent $script:BinPath
                    $binNameForOld = Split-Path -Leaf $script:BinPath
                    Get-ChildItem -LiteralPath $binParentForOld -Filter "$binNameForOld.old*" -File -ErrorAction SilentlyContinue |
                        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
                }
                Remove-OlemFromUserPath (Split-Path -Parent $script:BinPath)
                $binParent = Split-Path -Parent $script:BinPath
                if (-not $IsDryRun -and (Test-Path -LiteralPath $binParent) -and @(Get-ChildItem -LiteralPath $binParent -Force).Count -eq 0) {
                    Remove-Item -LiteralPath $binParent -Force -ErrorAction SilentlyContinue
                }
            } else {
                Write-OlemLog 'Olem binary is already removed.'
            }
        }
        'npm' {
            Write-OlemLog "Olem is managed by npm ($($script:BinPath)). Run: npm uninstall -g @olemer/cli"
        }
        default {
            Write-OlemLog 'Olem binary is not installed.'
        }
    }
}

# Step 5: Remove cache & global config if selected
if ($allItems[6].Checked) {
    if ($script:CacheDir -and (Test-Path -LiteralPath $script:CacheDir)) {
        if ($IsDryRun) { Write-OlemLog "[dry-run] Would remove cache directory: $($script:CacheDir)" }
        else { Remove-Item -LiteralPath $script:CacheDir -Recurse -Force; Write-OlemLog "Removed cache directory: $($script:CacheDir)" }
    }
    if (Test-Path -LiteralPath $script:ConfigDir) {
        if ($IsDryRun) { Write-OlemLog "[dry-run] Would remove config directory: $($script:ConfigDir)" }
        else { Remove-Item -LiteralPath $script:ConfigDir -Recurse -Force; Write-OlemLog "Removed config directory: $($script:ConfigDir)" }
    }
}

# Clean empty %LOCALAPPDATA%\olem parent directory if nothing remains
if (-not $IsDryRun -and $env:LOCALAPPDATA) {
    $olemLocalRoot = Join-Path $env:LOCALAPPDATA 'olem'
    if ((Test-Path -LiteralPath $olemLocalRoot) -and @(Get-ChildItem -LiteralPath $olemLocalRoot -Force).Count -eq 0) {
        Remove-Item -LiteralPath $olemLocalRoot -Force -ErrorAction SilentlyContinue
    }
}

if ($IsDryRun) {
    Write-OlemLog 'Dry-run complete — no files were modified.'
} else {
    Write-OlemLog 'Uninstall complete. User configurations in each AI tool were preserved.'
}
