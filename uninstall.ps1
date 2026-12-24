# Olem Interactive Uninstaller for Windows (PowerShell 5.1+ / pwsh 7+)
# Usage:
#   irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex
#   $env:OLEM_YES='1'; irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex
#   $env:OLEM_HOSTS='claude'; irm https://raw.githubusercontent.com/SuperGness/olem/main/uninstall.ps1 | iex

param(
    [ValidateNotNullOrEmpty()][string]$InstallDir = $(if ($env:OLEM_INSTALL_DIR) {
        $env:OLEM_INSTALL_DIR
    } elseif ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'olem\bin'
    } else {
        Join-Path $HOME '.local\bin'
    }),
    [ValidateNotNullOrEmpty()][string]$Hosts = $(if ($env:OLEM_HOSTS) { $env:OLEM_HOSTS } elseif ($env:OLEM_HOST) { $env:OLEM_HOST } else { '' }),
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
DeepSeek Harness, Pi Coding Agent, CodeBuddy, Kimi Code, Qoder), custom clients,
the installed olem.exe binary and local cache/config. Choose which items to remove
while preserving your own host settings.

Parameters:
  -InstallDir <dir>          Directory containing olem.exe
  -Hosts <list>              Comma-separated hosts to clean without prompting
                             (agy,claude,codex,dsh,pi,codebuddy,kimi,qoder, all, or none)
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

$script:BinKind = 'none'
$script:BinPath = ''
$script:CacheDir = Get-OlemCacheDir
$script:ConfigDir = Join-Path $HOME '.config\olem'
$script:ClaudeJson = if ($env:CLAUDE_CONFIG_DIR) { Join-Path $env:CLAUDE_CONFIG_DIR '.claude.json' } else { Join-Path $HOME '.claude.json' }

$script:Roots = [ordered]@{
    agy = if ($env:GEMINI_HOME) { $env:GEMINI_HOME } else { Join-Path $HOME '.gemini' }
    claude = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME '.claude' }
    codex = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
    dsh = if ($env:DSH_HOME) { $env:DSH_HOME } else { Join-Path $HOME '.dsh' }
    pi = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME '.pi\agent' }
}

function New-OlemMenuItem($Id, $Name, $Info, $Version, $Default = $true) {
    $checked = [bool]$Info -and $Default
    [pscustomobject]@{
        Id = $Id
        Name = $Name
        Present = [bool]$Info
        Info = $Info
        Version = $Version
        DefaultChecked = $checked
        Checked = $checked
    }
}

function Test-OlemFile($Path, $Pattern) {
    return [IO.File]::Exists($Path) -and [IO.File]::ReadAllText($Path) -match $Pattern
}

function Test-OlemMcpEntry($Path) {
    if (-not [IO.File]::Exists($Path)) { return $false }
    $raw = [IO.File]::ReadAllText($Path)
    return $raw.Contains('"mcpServers"') -and $raw.Contains('"olem"')
}

function Get-OlemUninstallItems {
    foreach ($id in $script:Roots.Keys) {
        $dir = $script:Roots[$id]
        $rules = Join-Path $dir 'AGENTS.md'
        $found = Test-Path -LiteralPath (Join-Path $dir 'olem-install.json')
        switch ($id) {
            'agy' {
                $name = 'Google Antigravity'
                $found = Test-Path -LiteralPath (Join-Path $dir 'config\plugins\olem')
                $rules = Join-Path $dir 'config\plugins\olem\rules\AGENTS.md'
            }
            'claude' {
                $name = 'Claude Code'
                $rules = Join-Path $dir 'CLAUDE.md'
                $found = $found -or (Test-OlemMcpEntry $script:ClaudeJson) -or
                    (Test-OlemFile (Join-Path $dir 'settings.json') 'mcp__olem__|hook (session-start|session-end|pre-compact|pre-tool-use|post-tool-use)')
            }
            'codex' {
                $name = 'Codex CLI'
                $found = $found -or (Test-OlemFile (Join-Path $dir 'config.toml') '\[mcp_servers\.olem\]') -or
                    (Test-Path -LiteralPath (Join-Path $dir 'skills\olem'))
            }
            'dsh' {
                $name = 'DeepSeek Harness (dsh)'
                $found = $found -or (Test-Path -LiteralPath (Join-Path $dir 'skills\olem'))
                $profiles = Join-Path $dir 'profiles'
                if (-not $found -and [IO.Directory]::Exists($profiles)) {
                    foreach ($profileDir in [IO.Directory]::EnumerateDirectories($profiles)) {
                        if (Test-OlemFile (Join-Path $profileDir 'cordis.patch.yml') 'mcp-olem') {
                            $found = $true
                            break
                        }
                    }
                }
            }
            'pi' {
                $name = 'Pi Coding Agent'
                $found = $found -or (Test-OlemMcpEntry (Join-Path $dir 'mcp.json')) -or
                    (Test-OlemFile (Join-Path $dir 'extensions\olem.ts') 'OLEM_MANAGED_EXTENSION')
            }
        }
        $found = $found -or (Test-OlemFile $rules '<!-- OLEM_MANAGED_START -->')
        $info = if ($found) { Format-OlemHomePath $dir } else { '' }
        $version = if ($found -and $interactive) { Get-OlemManagedVersion $rules }
        New-OlemMenuItem $id $name $info $version
    }

    $candidate = Join-Path $InstallDir 'olem.exe'
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $script:BinPath = $candidate
        $script:BinKind = 'standalone'
    } else {
        $script:BinPath = (Get-Command olem -CommandType Application,ExternalScript -ErrorAction SilentlyContinue).Source
        if ($script:BinPath) {
            $script:BinKind = if ($script:BinPath -match 'node_modules|npm|\.(cmd|ps1)$') { 'npm' } else { 'standalone' }
        }
    }
    $info = ''
    $version = $null
    if ($script:BinPath) {
        $info = if ($script:BinKind -eq 'npm') { 'npm (npm uninstall -g @olemer/cli)' } else { Format-OlemHomePath $script:BinPath }
    }
    if ($script:BinPath -and $interactive) {
        try {
            $line = & $script:BinPath --version 2>$null | Select-Object -First 1
            if ($line) { $version = ($line.Trim() -split '\s+')[-1] }
        } catch {
            Write-Verbose "Could not read the installed version from $script:BinPath. $_"
        }
    }
    New-OlemMenuItem binary 'Olem Binary' $info $version ($script:BinKind -eq 'standalone' -and -not $IsKeepBinary)

    $parts = @()
    if (Test-Path -LiteralPath $script:CacheDir) {
        $size = if ($interactive) { Format-OlemDirSize $script:CacheDir }
        $parts += "cache $size".TrimEnd()
    }
    if (Test-Path -LiteralPath $script:ConfigDir) { $parts += '~/.config/olem' }
    New-OlemMenuItem cache 'Cache & Global Config' ($parts -join ', ') $null $IsPurge

    $config = if ($env:XDG_CONFIG_HOME) { $env:XDG_CONFIG_HOME }
              elseif ($env:HOME) { Join-Path $env:HOME '.config' }
              else { $env:APPDATA }
    $info = if ($config -and (Test-Path -LiteralPath (Join-Path $config 'olem\hosts.json') -PathType Leaf)) {
        'CodeBuddy, Kimi Code, Qoder, custom'
    }
    New-OlemMenuItem managed 'Managed clients' $info $null
}

function Apply-OlemExplicitHosts([object[]]$Items, [string]$RawHosts) {
    $lower = ($RawHosts -replace '\s+', '').ToLowerInvariant()
    if (-not $lower.Trim(',')) { throw 'Empty host list. Use -Hosts none to skip host cleanup.' }
    for ($i = 0; $i -lt 5; $i++) { $Items[$i].Checked = $false }
    $Items[7].Checked = ($lower -eq 'all' -and $Items[7].Present)
    if ($lower -eq 'none') { return }
    if ($lower -eq 'all') {
        for ($i = 0; $i -lt 5; $i++) { $Items[$i].Checked = $true }
        return
    }
    $managed = @()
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
            { $_ -in 'codebuddy', 'kimi', 'qoder' } { if ($tok -notin $managed) { $managed += $tok } }
            default       { throw "Unknown host '$tok'. Expected one of: agy, claude, codex, dsh, pi, codebuddy, kimi, qoder, all, none." }
        }
    }
    if ($managed.Count) {
        $Items[7].Id = $managed -join ','
        $Items[7].Checked = $true
    }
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
            Write-OlemPart '*  ' 'Cyan'
            Write-OlemPart 'Olem Uninstaller ' 'White'
            Write-OlemPart "(preserves user host configs$dryTag)" 'DarkGray'
            Clear-OlemLineTail

            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart 'Select components to uninstall:' 'White'
            Clear-OlemLineTail

            Write-OlemPart '|  ' 'Cyan'
            Write-OlemPart 'Up/Down move · Space toggle · a all · d installed · Enter remove · q cancel' 'DarkGray'
            Clear-OlemLineTail

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail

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

                $state = if ($i -lt 5) { 'configured' } elseif ($i -eq 5) { 'installed' } else { 'found' }
                if ($it.Present) {
                    if ($it.Version -and $i -ne 6) { $state += " v$($it.Version)" }
                    Write-OlemPart $state 'Cyan'
                    if ($it.Info) { Write-OlemPart " ($($it.Info))" 'DarkGray' }
                } else {
                    Write-OlemPart "not $state" 'DarkGray'
                }
                Clear-OlemLineTail
            }

            Write-OlemPart '|' 'Cyan'
            Clear-OlemLineTail

            $checkedCount = @($Items | Where-Object { $_.Checked }).Count
            $presentCount = @($Items | Where-Object { $_.Present }).Count
            Write-OlemPart '\  ' 'Cyan'
            if ($checkedCount -gt 0) {
                Write-OlemPart "$checkedCount selected" 'Yellow'
                Write-OlemPart ' — press Enter to uninstall' 'DarkGray'
            } elseif ($presentCount -gt 0) {
                Write-OlemPart '0 selected — Space to check an item, or Enter to exit' 'DarkGray'
            } else {
                Write-OlemPart 'No Olem installation found — press Enter to exit' 'DarkGray'
            }
            Clear-OlemLineTail

            if ($startTop -lt 0) {
                try { $startTop = [Math]::Max(0, [Console]::CursorTop - $totalLines) } catch { $startTop = 0 }
            }

            $key = [Console]::ReadKey($true)
            $isCtrlC = (($key.Modifiers -band [ConsoleModifiers]::Control) -ne 0) -and ($key.Key -eq [ConsoleKey]::C)
            if ($isCtrlC -or $key.Key -eq [ConsoleKey]::Escape -or $key.Key -eq [ConsoleKey]::Q) {
                $outcome = 'cancel'
                break
            }
            if ($key.Key -eq [ConsoleKey]::Enter) { break }
            switch -Regex ($key.Key.ToString()) {
                '^(UpArrow|K)$' { $cursor = ($cursor + $Items.Count - 1) % $Items.Count }
                '^(DownArrow|J)$' { $cursor = ($cursor + 1) % $Items.Count }
                '^A$' {
                    foreach ($it in $Items) { $it.Checked = $checkedCount -ne $Items.Count }
                }
                '^D$' {
                    foreach ($it in $Items) { $it.Checked = $it.DefaultChecked }
                }
                '^(D|NumPad)([1-8])$' {
                    $cursor = [int]$Matches[2] - 1
                    $Items[$cursor].Checked = -not $Items[$cursor].Checked
                }
                '^Spacebar$' { $Items[$cursor].Checked = -not $Items[$cursor].Checked }
            }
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

function Update-OlemFile($Path, $Content, $Section) {
    if ($IsDryRun) {
        Write-OlemLog "[dry-run] Would remove $Section from $Path"
        return
    }
    $tmp = "$Path.olem.$([guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::Copy($Path, $tmp)
        [IO.File]::WriteAllText($tmp, $Content, [Text.UTF8Encoding]::new($false))
        [IO.File]::Replace($tmp, $Path, "$Path.olem.bak")
    } finally {
        if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
    }
    Write-OlemLog "Removed $Section from $Path"
}

function Remove-OlemFile($Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    if ($IsDryRun) {
        Write-OlemLog "[dry-run] Would remove $Path"
    } else {
        Remove-Item -LiteralPath $Path -Force
        Write-OlemLog "Removed $Path"
    }
}

function Remove-OlemEmptyDir($Path) {
    if (-not $IsDryRun -and [IO.Directory]::Exists($Path) -and
        -not (Get-ChildItem -LiteralPath $Path -Force | Select-Object -First 1)) {
        [IO.Directory]::Delete($Path)
    }
}

function Remove-OlemTomlServer($Path) {
    if (-not [IO.File]::Exists($Path)) { return }
    $raw = [IO.File]::ReadAllText($Path)
    if (-not $raw.Contains('[mcp_servers.olem]')) { return }
    $kept = [Text.StringBuilder]::new()
    $skip = $false
    $depth = 0
    $quote = ''
    foreach ($line in [regex]::Split($raw, '(?<=\n)')) {
        if (-not $quote -and -not $depth -and $line.TrimStart().StartsWith('[')) {
            $skip = $line.Trim() -cmatch '^\[mcp_servers\.olem\]\s*(#.*)?$'
        }
        if (-not $skip) { [void]$kept.Append($line) }
        # Table examples inside quoted strings and arrays are user data.
        for ($i = 0; $i -lt $line.Length; $i++) {
            $c = $line[$i]
            if ($quote) {
                if ($c -eq '\' -and $quote[0] -eq '"') {
                    $i++
                } elseif ($c -eq $quote[0] -and ($quote.Length -eq 1 -or
                    ($line[$i + 1] -eq $c -and $line[$i + 2] -eq $c))) {
                    $i += $quote.Length - 1
                    if ($quote.Length -eq 3) {
                        while ($line[$i + 1] -eq $c) { $i++ }
                    }
                    $quote = ''
                }
            } elseif ($c -eq '#') { break }
            elseif ($c -eq '[') { $depth++ }
            elseif ($c -eq ']') { $depth-- }
            elseif ($c -eq "'" -or $c -eq '"') {
                $quote = [string]$c
                if ($line[$i + 1] -eq $c -and $line[$i + 2] -eq $c) {
                    $quote *= 3
                    $i += 2
                }
            }
        }
    }
    if ($quote -or $depth) { throw "Unbalanced TOML delimiters in $Path" }
    if ($kept.Length -ne $raw.Length) { Update-OlemFile $Path $kept.ToString() '[mcp_servers.olem]' }
}

function Remove-OlemManagedBlock($Path, [switch]$Plugin) {
    if (-not [IO.File]::Exists($Path)) { return }
    $raw = [IO.File]::ReadAllText($Path)
    if ($Path -like '*.yml') {
        $start = '# --- OLEM_MANAGED_START ---'
        $end = '# --- OLEM_MANAGED_END ---'
    } else {
        $start = '<!-- OLEM_MANAGED_START -->'
        $end = '<!-- OLEM_MANAGED_END -->'
    }
    if (-not $raw.Contains($start)) { return }
    $kept = [Text.StringBuilder]::new()
    $inside = $false
    foreach ($line in [regex]::Split($raw, '(?<=\n)')) {
        $text = $line.Trim()
        if ($text -ceq $start -or $text -ceq $end) {
            if ($inside -eq ($text -ceq $start)) { throw "Unpaired Olem marker in $Path" }
            $inside = -not $inside
        } elseif (-not $inside) {
            [void]$kept.Append($line)
        }
    }
    if ($inside) { throw "Missing $end in $Path" }
    if ($Plugin -and -not $kept.Length) {
        Remove-OlemFile $Path
    } elseif ($kept.Length -ne $raw.Length) {
        Update-OlemFile $Path $kept.ToString() 'OLEM_MANAGED block'
    }
}

function Read-OlemJson($Path) {
    if (-not $Path -or -not [IO.File]::Exists($Path)) { return }
    try {
        $raw = [IO.File]::ReadAllText($Path)
        if (-not $raw.TrimStart().StartsWith('{')) { throw 'Expected a JSON object' }
        if ($PSVersionTable.PSVersion -ge [version]'7.5') {
            return ConvertFrom-Json -InputObject $raw -DateKind String
        }
        return ConvertFrom-Json -InputObject $raw
    } catch {
        throw "Cannot parse $Path. $($_.Exception.Message)"
    }
}

function Remove-OlemJsonEntries($HostId, $McpPath, $SettingsPath) {
    $mcp = Read-OlemJson $McpPath
    $prefs = Read-OlemJson $SettingsPath
    $server = $mcp.mcpServers.PSObject.Properties.Name -ccontains 'olem'
    $previous = $mcp.mcpServers.olem.command
    $changed = $false
    if ($HostId -eq 'claude' -and $prefs.permissions.allow -is [array]) {
        $allow = @($prefs.permissions.allow | Where-Object { $_ -cnotlike 'mcp__olem__*' })
        if ($allow.Count -ne $prefs.permissions.allow.Count) {
            $prefs.permissions.allow = $allow
            $changed = $true
        }
    }

    $pattern = '^(?:& )?(?<exe>"[^"]+"|''[^'']+''|[^"'';&|<> \t]+) hook (session-start|session-end|pre-compact|pre-tool-use|post-tool-use) --host ' + $HostId + '$'
    foreach ($event in @($prefs.hooks.PSObject.Properties)) {
        if ($event.Value -isnot [array] -or -not $event.Value.Count) { continue }
        $groups = foreach ($group in $event.Value) {
            if ($group.hooks -is [array] -and $group.hooks.Count) {
                $handlers = @($group.hooks | Where-Object {
                    if ($_.command -notmatch $pattern) { return $true }
                    $exe = $Matches.exe.Trim("'", '"')
                    $exe -ne $previous -and $exe -notmatch '(^|[\\/])olem(\.exe)?$'
                })
                if ($handlers.Count -ne $group.hooks.Count) {
                    $changed = $true
                    if (-not $handlers.Count) { continue }
                    $group.hooks = $handlers
                }
            }
            $group
        }
        if ($groups) { $event.Value = @($groups) }
        else { $prefs.hooks.PSObject.Properties.Remove($event.Name) }
    }
    if ($changed) {
        if ($prefs.hooks -and -not $prefs.hooks.PSObject.Properties.Name) {
            $prefs.PSObject.Properties.Remove('hooks')
        }
        $text = ConvertTo-Json -InputObject $prefs -Depth 100 -WarningAction Stop
        Update-OlemFile $SettingsPath ($text + "`n") 'Olem hooks & permissions'
    }
    if ($server) {
        $mcp.mcpServers.PSObject.Properties.Remove('olem')
        $text = ConvertTo-Json -InputObject $mcp -Depth 100 -WarningAction Stop
        Update-OlemFile $McpPath ($text + "`n") 'mcpServers.olem'
    }
}

function Invoke-OlemHostUninstall([string]$HostId) {
    if ($script:BinPath -and (Test-Path -LiteralPath $script:BinPath)) {
        $args = @('uninstall', '--global')
        if ($HostId -eq 'managed') { $args += '--managed-only' }
        else { $args += @('--host', $HostId) }
        if ($IsDryRun) { $args += '--dry-run' }
        & $script:BinPath @args
        if ($LASTEXITCODE -ne 0) {
            $code = $LASTEXITCODE
            [Console]::Error.WriteLine("[olem-uninstall] Failed to remove $HostId (exit=$code). Keeping the binary.")
            exit $code
        }
        return
    }

    if (-not $script:Roots.Contains($HostId)) {
        if ($HostId -eq 'managed') { $HostId = 'CodeBuddy, Kimi Code, Qoder and custom clients' }
        throw "Olem CLI not found. Cannot clean $HostId. Reinstall Olem and retry."
    }
    # Standalone cleanup when the executable has already been removed.
    $dir = $script:Roots[$HostId]
    switch ($HostId) {
        'agy' {
            $dir = Join-Path $dir 'config\plugins\olem'
            Remove-OlemManagedBlock (Join-Path $dir 'rules\AGENTS.md') -Plugin
            foreach ($name in 'plugin.json', 'mcp_config.json', 'hooks.json', 'assets\logo.svg') {
                Remove-OlemFile (Join-Path $dir $name)
            }
            Remove-OlemEmptyDir (Join-Path $dir 'rules')
            Remove-OlemEmptyDir (Join-Path $dir 'assets')
        }
        'claude' {
            Remove-OlemJsonEntries claude $script:ClaudeJson (Join-Path $dir 'settings.json')
            Remove-OlemManagedBlock (Join-Path $dir 'CLAUDE.md')
        }
        'codex' {
            Remove-OlemJsonEntries codex $null (Join-Path $dir 'hooks.json')
            Remove-OlemTomlServer (Join-Path $dir 'config.toml')
        }
        'dsh' {
            $profiles = Join-Path $dir 'profiles'
            if ([IO.Directory]::Exists($profiles)) {
                foreach ($profileDir in [IO.Directory]::EnumerateDirectories($profiles)) {
                    Remove-OlemManagedBlock (Join-Path $profileDir 'cordis.patch.yml')
                }
            }
        }
        'pi' {
            Remove-OlemJsonEntries pi (Join-Path $dir 'mcp.json') $null
            $extension = Join-Path $dir 'extensions\olem.ts'
            if (Test-OlemFile $extension 'OLEM_MANAGED_EXTENSION') { Remove-OlemFile $extension }
        }
    }
    if ($HostId -in 'codex', 'dsh') {
        $skill = Join-Path $dir 'skills\olem'
        $file = Join-Path $skill 'SKILL.md'
        if ((Test-OlemFile $file '(?m)^# Olem (Skill|CLI Fallback) \(mode=') -and
            -not ((Get-Item -LiteralPath $skill -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            Remove-OlemFile $file
            Remove-OlemEmptyDir $skill
        }
    }
    if ($HostId -in 'codex', 'dsh', 'pi') { Remove-OlemManagedBlock (Join-Path $dir 'AGENTS.md') }
    Remove-OlemFile (Join-Path $dir 'olem-install.json')
    if ($HostId -eq 'agy') { Remove-OlemEmptyDir $dir }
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

function Assert-OlemCachePath {
    if (-not (Test-Path -LiteralPath $script:CacheDir -PathType Container)) { return }
    $cache = Get-Item -LiteralPath $script:CacheDir -Force
    foreach ($protected in @((Join-Path $HOME '.config'), $env:LOCALAPPDATA)) {
        if (-not $protected) { continue }
        $dir = [IO.DirectoryInfo]::new($protected)
        while ($dir) {
            if ($cache.FullName.TrimEnd('\','/') -eq $dir.FullName.TrimEnd('\','/')) {
                throw "Unsafe OLEM_CACHE_DIR '$script:CacheDir'. Use a dedicated cache directory."
            }
            $dir = $dir.Parent
        }
    }
}

if ($IsPurge) { Assert-OlemCachePath }
$interactive = -not $Hosts -and -not $IsYes -and (Test-OlemInteractiveConsole)
$allItems = Get-OlemUninstallItems

# Step 2: Resolve selection
if ($Hosts) {
    Apply-OlemExplicitHosts -Items $allItems -RawHosts $Hosts
    if (-not $IsYes) {
        $allItems[5].Checked = $false
        if (-not $IsPurge) { $allItems[6].Checked = $false }
    }
} elseif ($interactive) {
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

if ($allItems[6].Checked -and -not $IsPurge) { Assert-OlemCachePath }

# Step 3: Clean selected host integrations FIRST (while olem.exe is still available)
foreach ($i in 0, 1, 2, 3, 4, 7) {
    if ($allItems[$i].Id -eq 'managed' -and -not $allItems[$i].Present) { continue }
    if ($allItems[$i].Checked) {
        Write-OlemLog "Cleaning host integration: $($allItems[$i].Name) ($($allItems[$i].Id))..."
        Invoke-OlemHostUninstall -HostId $allItems[$i].Id
    }
}

# Step 4: Remove olem.exe binary & clean User PATH if selected
if ($allItems[5].Checked -and -not $IsKeepBinary) {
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
                    $oldName = '^' + [regex]::Escape($binNameForOld) + '\.old\.(\d+)\.\d+$'
                    Get-ChildItem -LiteralPath $binParentForOld -Filter "$binNameForOld.old.*" -File |
                        Where-Object { $_.Name -match $oldName -and -not (Get-Process -Id $Matches[1] -ErrorAction SilentlyContinue) } |
                        Remove-Item -Force -ErrorAction SilentlyContinue
                }
                Remove-OlemFromUserPath (Split-Path -Parent $script:BinPath)
                Remove-OlemEmptyDir (Split-Path -Parent $script:BinPath)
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

# Step 5: Remove cache and global config if selected
if ($allItems[6].Checked) {
    foreach ($kind in 'cache', 'config') {
        $path = if ($kind -eq 'cache') { $script:CacheDir } else { $script:ConfigDir }
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
        if (Test-Path -LiteralPath (Join-Path $path 'hosts.json') -PathType Leaf) {
            Write-OlemLog "Keeping $path because it still contains the managed client registry (hosts.json)."
            continue
        }
        if ($IsDryRun) {
            Write-OlemLog "[dry-run] Would remove $kind directory: $path"
        } else {
            Remove-Item -LiteralPath $path -Recurse -Force
            Write-OlemLog "Removed $kind directory: $path"
        }
    }
}

# Clean empty %LOCALAPPDATA%\olem parent directory if nothing remains
if ($env:LOCALAPPDATA) { Remove-OlemEmptyDir (Join-Path $env:LOCALAPPDATA 'olem') }

if ($IsDryRun) {
    Write-OlemLog 'Dry-run complete — no files were modified.'
} else {
    Write-OlemLog 'Uninstall complete. User configurations in each AI tool were preserved.'
}
