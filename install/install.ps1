# AgentLens collector installer for Windows (PowerShell 5.1+).
#
#   irm https://github.com/<owner>/agentlens-cli/releases/latest/download/install.ps1 | iex
#
# Downloads the release archive, verifies its SHA-256 against the release's SHA256SUMS, installs
# agentlens.exe into %LOCALAPPDATA%\Programs\agentlens and adds that folder to the user PATH.
# No administrator rights needed.
#
# Environment variables:
#   AGENTLENS_VERSION         release tag to install, e.g. v0.1.0 (default: latest)
#   AGENTLENS_INSTALL_DIR     install folder (default: %LOCALAPPDATA%\Programs\agentlens)
#   AGENTLENS_REPO            GitHub owner/name of the public CLI repo (filled in for release
#                             copies: <owner>/agentlens-cli)
#   AGENTLENS_DOWNLOAD_BASE   alternative base URL or local folder with the archives and SHA256SUMS
#   AGENTLENS_NO_MODIFY_PATH  set to 1 to leave the user PATH unchanged
#   AGENTLENS_PRINT_BASE      set to 1 to print the download location that would be used, then exit

function Install-AgentLens {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $repo = if ($env:AGENTLENS_REPO) { $env:AGENTLENS_REPO } else { '__AGENTLENS_REPO__' }
    # Release builds substitute the repo placeholder above with the real repo; this copy
    # is split in two so the check below still recognises an unfilled placeholder.
    $placeholder = '__AGENTLENS_' + 'REPO__'
    $version = if ($env:AGENTLENS_VERSION) { $env:AGENTLENS_VERSION } else { 'latest' }

    if ($env:AGENTLENS_DOWNLOAD_BASE) {
        $base = $env:AGENTLENS_DOWNLOAD_BASE.TrimEnd('/', '\')
    } else {
        if (-not $repo -or $repo -eq $placeholder) {
            throw 'No download source configured; set AGENTLENS_REPO=owner/name'
        }
        $base = if ($version -eq 'latest') { "https://github.com/$repo/releases/latest/download" } else { "https://github.com/$repo/releases/download/$version" }
    }

    if ($env:AGENTLENS_PRINT_BASE -eq '1') {
        Write-Output $base
        return
    }

    # Only needed (and only defined on Windows) for an actual install, so after the print-base exit.
    $installDir = if ($env:AGENTLENS_INSTALL_DIR) { $env:AGENTLENS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\agentlens' }

    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($arch -ne 'AMD64' -and $arch -ne 'ARM64') { throw "Unsupported architecture: $arch" }
    # Windows on ARM runs the x64 build under emulation.
    $asset = 'agentlens-x86_64-pc-windows-msvc.zip'

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("agentlens-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        function Get-ReleaseFile([string]$name, [string]$dest) {
            if ($base -match '^https://') {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                Invoke-WebRequest -UseBasicParsing -Uri "$base/$name" -OutFile $dest
            } elseif ($base -match '^http://') {
                throw "Refusing to download over plain HTTP: $base"
            } else {
                Copy-Item -LiteralPath (Join-Path $base $name) -Destination $dest
            }
        }

        Write-Host "Downloading $asset ..."
        $zip = Join-Path $tmp $asset
        $sums = Join-Path $tmp 'SHA256SUMS'
        Get-ReleaseFile $asset $zip
        Get-ReleaseFile 'SHA256SUMS' $sums

        $expected = $null
        foreach ($line in Get-Content -LiteralPath $sums) {
            $parts = $line.Trim() -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $asset) { $expected = $parts[0].ToLowerInvariant(); break }
        }
        if (-not $expected) { throw "$asset is not listed in SHA256SUMS" }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for $asset (expected $expected, got $actual); nothing was installed"
        }
        Write-Host "Checksum verified (sha256 $actual)."

        $extract = Join-Path $tmp 'x'
        Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
        $exe = Join-Path $extract 'agentlens.exe'
        if (-not (Test-Path -LiteralPath $exe)) { throw 'Archive does not contain agentlens.exe' }

        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        $target = Join-Path $installDir 'agentlens.exe'
        Copy-Item -LiteralPath $exe -Destination $target -Force

        if ($env:AGENTLENS_NO_MODIFY_PATH -ne '1') {
            $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            $entries = @($userPath -split ';' | Where-Object { $_ })
            if ($entries -notcontains $installDir) {
                [Environment]::SetEnvironmentVariable('Path', (($entries + $installDir) -join ';'), 'User')
                Write-Host "Added $installDir to your user PATH (open a new terminal to use it)."
            }
        }

        $ver = & $target version
        Write-Host "Installed $ver to $target"
        Write-Host "Next: run 'agentlens scan'. It works offline and uploads nothing."
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-AgentLens
