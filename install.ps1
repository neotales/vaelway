<#
.SYNOPSIS
Install Vaelway with HTTPS/TLS 1.2+, checksum and archive validation.
.DESCRIPTION
Parameters override VAELWAY_* environment variables. Supports iex and direct
invocation, Windows PowerShell 5.1+, and PowerShell 7+ on Linux/macOS.
Only bin/vaelway[.exe] and share/vaelway/LICENSE.md are replaced.
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$InstallDir,
    [string]$ReleaseBase,
    [string]$LatestUrl,
    [string]$Target,
    [string]$Libc,
    [switch]$NoModifyPath,
    [switch]$Quiet,
    [switch]$Help
)

$savedError = $ErrorActionPreference
$savedProgress = $ProgressPreference
$savedTls = [Net.ServicePointManager]::SecurityProtocol
$tempRoot = $null
try {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    if ($Help) {
        Write-Output @'
Usage: ./install.ps1 [-Version TAG] [-InstallDir DIR] [-ReleaseBase URL]
                     [-LatestUrl URL] [-Target SLUG] [-Libc gnu|musl]
                     [-NoModifyPath] [-Quiet] [-Help]
Environment: VAELWAY_VERSION, VAELWAY_INSTALL_DIR (fallback VAEL_INSTALL_DIR),
VAELWAY_RELEASE_BASE, VAELWAY_LATEST_URL, VAELWAY_TARGET, VAELWAY_LIBC,
VAELWAY_NO_MODIFY_PATH and VAELWAY_QUIET (1/true/yes).
Defaults: latest.txt at https://vaelway.com then GitHub dev; ~/.vael;
https://github.com/vaelworks/vaelway/releases/download; detected native target.
Parameters override environment. Unix profiles are never edited.
Targets accept normalized slugs or Rust triples; libc defaults to detection on Linux.
VAELWAY_ALLOW_INSECURE_LOCALHOST=1 permits HTTP loopback mock tests only.
'@
        return
    }
    if ($PSVersionTable.PSVersion -lt [version]'5.1') { throw 'PowerShell 5.1+ is required' }
    $onWindows = $env:OS -eq 'Windows_NT' -or $PSVersionTable.PSEdition -eq 'Desktop'
    if (-not $onWindows -and $PSVersionTable.PSVersion.Major -lt 7) { throw 'Unix requires PowerShell 7+' }
    # Capture binding at script scope, not inside a helper ($PSBoundParameters is local).
    foreach ($name in @('Version', 'InstallDir', 'ReleaseBase', 'LatestUrl', 'Target', 'Libc', 'NoModifyPath', 'Quiet')) {
        if (-not $PSBoundParameters.ContainsKey($name)) {
            $envName = 'VAELWAY_' + ([regex]::Replace($name, '([a-z])([A-Z])', '$1_$2')).ToUpperInvariant()
            $value = [Environment]::GetEnvironmentVariable($envName)
            if ($name -eq 'NoModifyPath' -or $name -eq 'Quiet') {
                Set-Variable -Name $name -Value ($value -cmatch '^(1|true|yes)$')
            } elseif ($null -ne $value) {
                Set-Variable -Name $name -Value $value
            }
        }
    }
    if (-not $PSBoundParameters.ContainsKey('InstallDir') -and $null -eq $env:VAELWAY_INSTALL_DIR) {
        $InstallDir = $env:VAEL_INSTALL_DIR
    }
    if ([string]::IsNullOrEmpty($InstallDir)) { $InstallDir = Join-Path $HOME '.vael' }
    if ([string]::IsNullOrEmpty($ReleaseBase)) { $ReleaseBase = 'https://github.com/vaelworks/vaelway/releases/download' }
    $maxBytes = [long]268435456
    function Write-Log([string]$Message) { if (-not $Quiet) { Write-Host "vaelway: $Message" } }
    function Assert-Url([string]$Url) {
        $uri = $null
        if ($Url -match '[\x00-\x20\x7f\\]' -or
            -not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or
            $uri.UserInfo -or $uri.Fragment) { throw 'invalid download URL' }
        if ($uri.Scheme -eq 'https') { return $uri }
        if ($env:VAELWAY_ALLOW_INSECURE_LOCALHOST -eq '1' -and $uri.Scheme -eq 'http' -and
            $Url -cmatch '^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/|$)') { return $uri }
        throw 'refusing non-HTTPS URL'
    }
    function Save-Download([string]$Url, [string]$Destination, [long]$Cap) {
        # Disable automatic redirects: validate every new authority and scheme.
        # Stream with a hard bound instead of checking only after a full download.
        $uri = Assert-Url $Url
        Add-Type -AssemblyName System.Net.Http
        $handler = New-Object Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false
        if ($handler.PSObject.Properties['SslProtocols']) {
            $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12
            if ([enum]::GetNames([Security.Authentication.SslProtocols]) -contains 'Tls13') {
                $handler.SslProtocols = $handler.SslProtocols -bor [Security.Authentication.SslProtocols]::Tls13
            }
        }
        $client = New-Object Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(300)
        try {
            for ($redirect = 0; $redirect -le 5; $redirect++) {
                $response = $client.GetAsync($uri, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                try {
                    if ([int]$response.StatusCode -ge 300 -and [int]$response.StatusCode -lt 400) {
                        if ($redirect -eq 5 -or $null -eq $response.Headers.Location) { throw 'invalid redirect' }
                        $next = New-Object Uri($uri, $response.Headers.Location)
                        $next = Assert-Url $next.AbsoluteUri
                        if ($uri.Scheme -ne $next.Scheme -or
                            ($uri.Scheme -eq 'http' -and $uri.Authority -ne $next.Authority)) { throw 'unsafe redirect' }
                        $uri = $next
                        continue
                    }
                    [void]$response.EnsureSuccessStatusCode()
                    if ($response.Content.Headers.ContentLength -gt $Cap) { throw 'download too large' }
                    $inputStream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    $outputStream = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew)
                    try {
                        $buffer = New-Object byte[] 65536
                        $total = [long]0
                        while (($n = $inputStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            $total += $n
                            if ($total -gt $Cap) { throw 'download too large' }
                            $outputStream.Write($buffer, 0, $n)
                        }
                        if ($total -eq 0) { throw 'empty download' }
                    } finally { $outputStream.Dispose(); $inputStream.Dispose() }
                    return
                } finally { $response.Dispose() }
            }
        } finally { $client.Dispose(); $handler.Dispose() }
    }
    function Assert-Version([string]$Tag) {
        if ($Tag.Length -gt 80 -or $Tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9]+([.-][A-Za-z0-9]+)*)?\z') {
            throw 'invalid release tag'
        }
    }
    function Assert-Ancestors([string]$Path) {
        $current = [IO.Path]::GetFullPath($Path)
        while ($current) {
            if (Test-Path -LiteralPath $current) {
                $item = Get-Item -LiteralPath $current -Force
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'reparse point in install path' }
            }
            $parent = [IO.Path]::GetDirectoryName($current)
            if ($parent -eq $current) { break }
            $current = $parent
        }
    }
    function Invoke-Tool([string]$Name, [string[]]$Arguments) {
        & $Name @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Name failed ($LASTEXITCODE)" }
    }
    function Assert-Member([string]$Name, [bool]$Directory, $Seen) {
        if (-not $Seen.Add($Name)) { throw 'duplicate archive entry' }
        if ($Name.Length -gt 256 -or $Name -match '[\x00-\x1f\x7f\\]') { throw 'unsafe archive path' }
        if ($Directory) {
            if ($Name -cne "$bundle/" -and $Name -cne "$bundle/examples/") { throw 'unexpected archive directory' }
        } elseif ($Name -cnotin @("$bundle/$exeName", "$bundle/LICENSE.md", "$bundle/README.md",
                    "$bundle/CHANGELOG.md", "$bundle/examples/vaelway.ucl", "$bundle/examples/vaelway.toml")) {
            throw 'unexpected archive file'
        }
    }
    function Assert-Payload($Seen) {
        if (-not $Seen.Contains("$bundle/$exeName") -or -not $Seen.Contains("$bundle/LICENSE.md")) { throw 'missing binary or license' }
    }
    function Expand-SafeZip([string]$Archive, [string]$Destination) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
        try {
            $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            $total = [long]0
            # Full validation pass before creating any member.
            foreach ($entry in $zip.Entries) {
                $attrs = [long]$entry.ExternalAttributes -band 0xffffffffL
                $type = ($attrs -shr 16) -band 0xf000
                $dir = $entry.FullName.EndsWith('/')
                if (($attrs -band 0x400) -ne 0 -or
                    ($type -ne 0 -and $type -ne 0x8000 -and $type -ne 0x4000) -or
                    ($type -eq 0x4000 -and -not $dir) -or ($type -eq 0x8000 -and $dir)) { throw 'unsafe zip member type' }
                Assert-Member $entry.FullName $dir $seen
                $total += $entry.Length
                if ($entry.Length -lt 0 -or $total -gt $maxBytes -or $seen.Count -gt 8) { throw 'zip size limit exceeded' }
            }
            Assert-Payload $seen
            $written = [long]0
            foreach ($entry in $zip.Entries) {
                $dest = Join-Path $Destination $entry.FullName
                if ($entry.FullName.EndsWith('/')) {
                    [void][IO.Directory]::CreateDirectory($dest)
                    continue
                }
                [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
                $src = $entry.Open()
                $dst = [IO.File]::Open($dest, [IO.FileMode]::CreateNew)
                try {
                    $buffer = New-Object byte[] 65536
                    $memberBytes = [long]0
                    while (($n = $src.Read($buffer, 0, $buffer.Length)) -gt 0) {
                        $written += $n; $memberBytes += $n
                        if ($written -gt $maxBytes -or $memberBytes -gt $entry.Length) { throw 'zip expansion limit exceeded' }
                        $dst.Write($buffer, 0, $n)
                    }
                    if ($memberBytes -ne $entry.Length) { throw 'zip size mismatch' }
                } finally { $dst.Dispose(); $src.Dispose() }
            }
        } finally { $zip.Dispose() }
    }
    function Expand-SafeTar([string]$Archive, [string]$Destination) {
        $names = @(Invoke-Tool tar @('-tzf', $Archive))
        $verbose = @(Invoke-Tool tar @('-tvzf', $Archive))
        if ($names.Count -ne $verbose.Count -or $names.Count -gt 8) { throw 'archive listing mismatch' }
        $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $total = [long]0
        for ($i = 0; $i -lt $names.Count; $i++) {
            $line = [string]$verbose[$i]
            if ($line -match ' link to | -> ' -or $line -cnotmatch '^[d-]') { throw 'unsafe tar member type' }
            $tokens = $line -split '\s+'
            if ($tokens[1].Contains('/')) { $sizeIndex = 2; $dateIndex = 3 }
            elseif ($tokens[1] -cmatch '^[0-9]+$') { $sizeIndex = 4; $dateIndex = 5 }
            else { throw 'unknown tar listing format' }
            if ($tokens.Count -le ($dateIndex + 1) -or $tokens[$sizeIndex] -cnotmatch '^[0-9]{1,12}$' -or
                $tokens[$dateIndex] -cnotmatch '^([0-9]{4}-[0-9]{2}-[0-9]{2}|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$') {
                throw 'invalid tar size or date'
            }
            $total += [long]$tokens[$sizeIndex]
            if ($total -gt $maxBytes) { throw 'tar size limit exceeded' }
            Assert-Member ([string]$names[$i]) ($line.StartsWith('d')) $seen
        }
        Assert-Payload $seen
        $tarVersion = @(Invoke-Tool tar @('--version')) -join "`n"
        if ($tarVersion.Contains('GNU tar')) {
            Invoke-Tool tar @('--no-same-owner', '--no-same-permissions', '-xzf', $Archive, '-C', $Destination)
        } else { Invoke-Tool tar @('-xzf', $Archive, '-C', $Destination) }
    }
    function Install-File([string]$Source, [string]$Destination, [string]$Mode) {
        Assert-Ancestors $Destination
        $item = Get-Item -LiteralPath $Source -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'non-regular payload' }
        $parent = [IO.Path]::GetDirectoryName($Destination)
        [void][IO.Directory]::CreateDirectory($parent)
        $tmp = Join-Path $parent ('.vaelway-new-' + [guid]::NewGuid().ToString('n'))
        try {
            $src = [IO.File]::OpenRead($Source)
            $dst = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew)
            try { $src.CopyTo($dst) } finally { $src.Dispose(); $dst.Dispose() }
            if ($onWindows) {
                if ([IO.File]::Exists($Destination)) { [IO.File]::Replace($tmp, $Destination, $null) }
                else { [IO.File]::Move($tmp, $Destination) }
            } else {
                Invoke-Tool chmod @($Mode, $tmp)
                Invoke-Tool mv @('-f', '--', $tmp, $Destination)
            }
        } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
    }
    function Add-UserPath([string]$Entry) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $raw = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            if ($kind -notin @([Microsoft.Win32.RegistryValueKind]::String, [Microsoft.Win32.RegistryValueKind]::ExpandString)) { throw 'user Path is not a string' }
            $found = $false
            foreach ($part in $raw.Split(';')) {
                if ([Environment]::ExpandEnvironmentVariables($part).TrimEnd('\') -ieq $Entry.TrimEnd('\')) { $found = $true }
            }
            if (-not $found) {
                if ($raw.Length -eq 0) { $updated = $Entry }
                elseif ($raw.EndsWith(';')) { $updated = $raw + $Entry }
                else { $updated = $raw + ';' + $Entry }
                $key.SetValue('Path', $updated, $kind)
            }
        } finally { $key.Dispose() }
        # Best effort only: headless Windows need not have a usable window station.
        try {
            if (-not ('VaelwayInstaller.Native' -as [type])) {
                Add-Type -Namespace VaelwayInstaller -Name Native -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, UIntPtr w, string l, uint f, uint t, out UIntPtr r);'
            }
            $result = [UIntPtr]::Zero
            [void][VaelwayInstaller.Native]::SendMessageTimeoutW([IntPtr]0xffff, 0x1a, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
        } catch { }
        if ($env:PATH.Split(';') -notcontains $Entry) { $env:PATH += ';' + $Entry }
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [void](Assert-Url $ReleaseBase)
    if ($LatestUrl) { [void](Assert-Url $LatestUrl) }
    if ($InstallDir -match '[\x00-\x1f\x7f]') { throw 'invalid install directory' }
    $InstallDir = [IO.Path]::GetFullPath($InstallDir)
    if ($InstallDir.TrimEnd([char[]]'\/') -eq [IO.Path]::GetPathRoot($InstallDir).TrimEnd([char[]]'\/')) { throw 'refusing root install directory' }
    Assert-Ancestors $InstallDir
    if ($Libc -cnotin @('', 'gnu', 'musl')) { throw 'unsupported libc (expected gnu or musl)' }
    if (-not $Target) {
        if ($onWindows) {
            # OSArchitecture reports the native OS even under x64 emulation.
            try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() }
            catch {
                $arch = $env:PROCESSOR_ARCHITEW6432
                if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
            }
            if ($arch -in @('Arm64', 'aarch64')) { $Target = 'windows-arm64' }
            elseif ($arch -in @('X64', 'AMD64', 'x86_64')) { $Target = 'windows-amd64' }
            else { throw 'no Windows release for this architecture' }
        } else {
            $os = (Invoke-Tool uname @('-s')).Trim()
            $arch = (Invoke-Tool uname @('-m')).Trim()
            if ($arch -in @('arm64', 'aarch64')) { $arch = 'arm64' }
            elseif ($arch -in @('x86_64', 'amd64')) { $arch = 'amd64' }
            elseif ($os -eq 'Linux' -and ($arch -like 'armv7*' -or $arch -in @('Arm', 'armv8l', 'armhf'))) { $arch = 'arm32' }
            else { throw 'unsupported architecture' }
            if ($os -eq 'Linux') {
                if (-not $Libc) {
                    $Libc = 'gnu'
                    if (Test-Path -LiteralPath '/etc/alpine-release') { $Libc = 'musl' }
                    elseif (Get-Command ldd -ErrorAction SilentlyContinue) {
                        # musl ldd can print its version to stderr and exit 1.
                        $ldd = & ldd --version 2>&1
                        if (($ldd -join "`n") -match 'musl') { $Libc = 'musl' }
                    }
                }
                $Target = "linux-$arch"
                if ($Libc -eq 'musl') { $Target += '-musl' }
            }
            elseif ($os -eq 'Darwin') {
                if ($arch -eq 'amd64') {
                    $translated = & sysctl -n sysctl.proc_translated 2>$null
                    if ($translated -eq '1') { $arch = 'arm64' }
                }
                $Target = "macos-$arch"
            } else { throw 'unsupported OS' }
        }
    }
    # Explicit targets take precedence over libc detection and overrides.
    $aliases = @{
        'x86_64-unknown-linux-gnu' = 'linux-amd64'
        'aarch64-unknown-linux-gnu' = 'linux-arm64'
        'x86_64-unknown-linux-musl' = 'linux-amd64-musl'
        'aarch64-unknown-linux-musl' = 'linux-arm64-musl'
        'armv7-unknown-linux-gnueabihf' = 'linux-arm32'
        'armv7-unknown-linux-musleabihf' = 'linux-arm32-musl'
        'linux-armv7' = 'linux-arm32'
        'linux-armv7-musl' = 'linux-arm32-musl'
        'x86_64-apple-darwin' = 'macos-amd64'
        'aarch64-apple-darwin' = 'macos-arm64'
        'x86_64-pc-windows-msvc' = 'windows-amd64'
        'aarch64-pc-windows-msvc' = 'windows-arm64'
    }
    if ($aliases.ContainsKey($Target)) { $Target = $aliases[$Target] }
    switch -CaseSensitive ($Target) {
        { $_ -cin @('windows-amd64', 'windows-arm64') } { $extension = 'zip'; $exeName = 'vaelway.exe' }
        { $_ -cin @('linux-amd64', 'linux-arm64', 'linux-amd64-musl', 'linux-arm64-musl', 'linux-arm32', 'linux-arm32-musl', 'macos-amd64', 'macos-arm64') } {
            $extension = 'tar.gz'; $exeName = 'vaelway'
        }
        default { throw 'unsupported release target' }
    }
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('vaelway-install-' + [guid]::NewGuid().ToString('n'))
    [void][IO.Directory]::CreateDirectory($tempRoot)
    if (-not $onWindows) { Invoke-Tool chmod @('0700', $tempRoot) }
    if (-not $Version) {
        $urls = @('https://vaelway.com/latest.txt', 'https://raw.githubusercontent.com/vaelworks/vaelway/dev/latest.txt')
        if ($LatestUrl) { $urls = @($LatestUrl) }
        foreach ($url in $urls) {
            $pointer = Join-Path $tempRoot ([guid]::NewGuid().ToString('n') + '.txt')
            try {
                Save-Download $url $pointer 128
                $Version = [IO.File]::ReadAllText($pointer).TrimEnd("`r", "`n")
                Assert-Version $Version
                break
            } catch { $Version = ''; Write-Log "version pointer unavailable: $url" }
        }
    }
    Assert-Version $Version
    $bundle = "vaelway-$Version-$Target"
    $asset = "$bundle.$extension"
    $sums = Join-Path $tempRoot 'SHA256SUMS'
    $archive = Join-Path $tempRoot $asset
    Save-Download ($ReleaseBase.TrimEnd('/') + "/$Version/SHA256SUMS") $sums 1048576
    Save-Download ($ReleaseBase.TrimEnd('/') + "/$Version/$asset") $archive $maxBytes
    $hashes = @()
    foreach ($line in [IO.File]::ReadAllLines($sums)) {
        if ($line -cmatch '\A([0-9a-fA-F]{64})  (\S+)\z' -and $Matches[2] -ceq $asset) { $hashes += $Matches[1] }
    }
    if ($hashes.Count -ne 1) { throw 'missing or duplicate checksum' }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ine $hashes[0]) { throw 'SHA-256 mismatch' }
    if ($onWindows) { Unblock-File -LiteralPath $archive }
    $extract = Join-Path $tempRoot 'extract'
    [void][IO.Directory]::CreateDirectory($extract)
    if ($extension -eq 'zip') { Expand-SafeZip $archive $extract }
    else { Expand-SafeTar $archive $extract }
    $total = [long]0
    foreach ($item in Get-ChildItem -LiteralPath $extract -Recurse -Force) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'reparse point in payload' }
        if (-not $item.PSIsContainer) { $total += $item.Length }
    }
    if ($total -gt $maxBytes) { throw 'expanded size limit exceeded' }
    $exe = Join-Path $InstallDir "bin/$exeName"
    Install-File (Join-Path $extract "$bundle/$exeName") $exe '0755'
    Install-File (Join-Path $extract "$bundle/LICENSE.md") (Join-Path $InstallDir 'share/vaelway/LICENSE.md') '0644'
    if ($onWindows) { Unblock-File -LiteralPath $exe }
    $output = & $exe --version
    if ($LASTEXITCODE -ne 0 -or (@($output) -join "`n").TrimEnd("`r", "`n") -cne "vaelway $($Version.Substring(1))") { throw 'installed binary version check failed' }
    Write-Log "$output installed in $(Join-Path $InstallDir 'bin')"
    if (-not $NoModifyPath) {
        $binDir = Join-Path $InstallDir 'bin'
        if ($onWindows) { Add-UserPath $binDir }
        elseif (-not $Quiet -and $env:PATH.Split(':') -cnotcontains $binDir) {
            $quoted = "'" + $binDir.Replace("'", "'\''") + "'"
            Write-Host ('Shell profiles unchanged. Add to PATH: export PATH=' + $quoted + ':"$PATH"')
        }
    }
} finally {
    if ($tempRoot -and [IO.Directory]::Exists($tempRoot)) { Remove-Item -LiteralPath $tempRoot -Recurse -Force }
    [Net.ServicePointManager]::SecurityProtocol = $savedTls
    $ErrorActionPreference = $savedError
    $ProgressPreference = $savedProgress
}
