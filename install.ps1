# Olem One-Command Installer for Windows (PowerShell 5.1+ / pwsh 7+)
# Usage:
#   irm https://raw.githubusercontent.com/SuperGness/olem/main/install.ps1 | iex

$ErrorActionPreference = 'Stop'

$Repo = if ($env:OLEM_REPO) { $env:OLEM_REPO } else { 'SuperGness/olem' }
$Version = if ($env:OLEM_VERSION) { $env:OLEM_VERSION } else { 'latest' }
$InstallDir = if ($env:OLEM_INSTALL_DIR) {
    $env:OLEM_INSTALL_DIR
} elseif ($env:LOCALAPPDATA) {
    Join-Path $env:LOCALAPPDATA 'olem\bin'
} else {
    Join-Path $HOME '.local\bin'
}
$Mode = if ($env:OLEM_MODE) { $env:OLEM_MODE } else { 'full' }
$NoSetup = ($env:OLEM_NO_SETUP -eq '1' -or $env:OLEM_NO_SETUP -eq 'true')
$LocalArchive = $env:OLEM_ARCHIVE

function Write-OlemLog([string]$Message) {
    Write-Host "[olem-install] $Message"
}

function Get-OlemTargetTriple {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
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
    $StageBin = Join-Path $InstallDir (".olem-tmp-" + $PID + ".exe")
    Copy-Item -LiteralPath $BinItem.FullName -Destination $StageBin -Force
    Move-Item -LiteralPath $StageBin -Destination $DestBin -Force

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $PathEntries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if (-not ($PathEntries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $NewUserPath = if ($UserPath) { "$InstallDir;$UserPath" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
        Write-OlemLog "Added '$InstallDir' to User PATH."
    }
    if (-not (($env:Path -split ';') | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $env:Path = "$InstallDir;$env:Path"
    }

    $VerOut = & $DestBin --version
    Write-OlemLog "Installed $VerOut -> $DestBin"

    if (-not $NoSetup) {
        Write-OlemLog "Running global host setup (mode=$Mode)..."
        $env:OLEM_INSTALL_DIR = $InstallDir
        & $DestBin setup --mode $Mode --binary $DestBin
    }
} finally {
    if (Test-Path -LiteralPath $TmpDir) {
        Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
