<#
.SYNOPSIS
    Read-only screening of IIS and classic ASP.NET servers for NemesIIS
    (CVE-2026-142748) and iis2bleed (CVE-2026-145705).

.DESCRIPTION
    Run on a Windows server, or on several through PowerShell remoting with
    -ComputerName. The script only reads the registry, IIS configuration
    files and local folders. It writes no file, changes no setting, sends
    nothing outside the PowerShell session and never returns a key, password
    or connection string. Reading files can still update access times or
    produce audit events, as any read does.

    For each server it returns one object with:
      - IIS (W3SVC) presence and state;
      - the .NET Framework 4.x release and its version label;
      - the IIS applications whose pool loads a .NET CLR (a screening
        indicator for classic ASP.NET, not proof that ASP.NET is used);
      - the HTTP.sys protocol settings for HTTP/2 and HTTP/3 as configured
        in the registry (present, absent or unreadable);
      - the configuration files that declare an explicit machineKey
        (file path only, never the value);
      - .aspx, .ashx, .asmx, .asp and .dll files created or modified under
        the application folders since -Since, as a hunting lead;
      - the CBS hotfix records installed since -Since;
      - every section that could not be fully inspected, marked incomplete.

    It does not decide whether a server is patched. Compare the build and
    updates with Microsoft's advisories for your exact Windows and
    .NET Framework versions.

    The output contains site names, bindings and folder paths. Treat it as
    internal information.

.PARAMETER ComputerName
    Servers to inspect through PowerShell remoting. Default: this computer.

.PARAMETER Since
    Start date for the recent-file and hotfix checks. Default: 2026-12-08.

.PARAMETER MaxFiles
    Maximum number of entries examined per application folder. Default: 200000.

.EXAMPLE
    .\Test-IisAspNetExposure.ps1 | Format-List

.EXAMPLE
    .\Test-IisAspNetExposure.ps1 -ComputerName web01, web02 | ConvertTo-Json -Depth 6
#>
[CmdletBinding()]
param(
    [string[]] $ComputerName = @($env:COMPUTERNAME),
    [datetime] $Since = [datetime]'2026-12-08',
    [ValidateRange(1000, 5000000)]
    [int] $MaxFiles = 200000,
    # Test harness only: reads configuration from this folder instead of
    # %WINDIR% and inspects it as if IIS were installed. Local runs only.
    [Parameter(DontShow)]
    [string] $TestRoot
)

$inspect = {
    param([datetime] $Since, [int] $MaxFiles, [string] $TestRoot)
    $windir = if ($TestRoot) { $TestRoot } else { $env:WINDIR }

    $incomplete = New-Object System.Collections.Generic.List[string]
    $maxConfigBytes = 10MB

    function Get-RegState([string] $Path, [string] $Name) {
        try {
            $key = Get-Item -LiteralPath $Path -ErrorAction Stop
            $value = $key.GetValue($Name, $null)
            if ($null -eq $value) { return 'absent' }
            return [string]$value
        } catch { return 'unreadable' }
    }

    function Get-NetFxLabel([object] $Release) {
        if ($null -eq $Release) { return $null }
        $r = [int]$Release
        # Minimum release values documented by Microsoft.
        if ($r -ge 533320) { return '4.8.1 or later' }
        if ($r -ge 528040) { return '4.8' }
        if ($r -ge 461808) { return '4.7.2' }
        if ($r -ge 461308) { return '4.7.1' }
        if ($r -ge 460798) { return '4.7' }
        if ($r -ge 394802) { return '4.6.2' }
        return 'older than 4.6.2'
    }

    # A path is inspected only when it is a local, fully qualified path with
    # no reparse point (junction or symbolic link) in any component, so that
    # no read leaves the machine.
    function Test-LocalPath([string] $Path) {
        if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
        if ($Path -match '%') { return $false }
        if ($Path -notmatch '^[A-Za-z]:\\') { return $false }
        try {
            $drive = New-Object System.IO.DriveInfo($Path.Substring(0, 1))
            if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) { return $false }
            $current = [System.IO.DirectoryInfo]::new($Path)
            while ($null -ne $current) {
                if ($current.Exists -and ($current.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { return $false }
                $current = $current.Parent
            }
            return $true
        } catch { return $false }
    }

    # Parses a configuration file with DTDs prohibited, no resolver and a size
    # cap. Returns $null on any failure; no exception text ever leaves here,
    # because exception messages can quote the file's content.
    function Read-XmlSafe([string] $File) {
        $stream = $null; $reader = $null
        try {
            $info = [System.IO.FileInfo]::new($File)
            if (-not $info.Exists -or $info.Length -gt $maxConfigBytes) { return $null }
            if ($info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return $null }
            $settings = New-Object System.Xml.XmlReaderSettings
            $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
            $settings.XmlResolver = $null
            $settings.MaxCharactersInDocument = $maxConfigBytes
            $stream = [System.IO.File]::Open($File, 'Open', 'Read', 'ReadWrite')
            $reader = [System.Xml.XmlReader]::Create($stream, $settings)
            $doc = New-Object System.Xml.XmlDocument
            $doc.XmlResolver = $null
            $doc.Load($reader)
            return $doc
        } catch {
            return $null
        } finally {
            if ($reader) { $reader.Dispose() }
            if ($stream) { $stream.Dispose() }
        }
    }

    # True when a machineKey declares a key that is not an AutoGenerate value,
    # false when none does, $null when the file could not be parsed. A
    # protected (encrypted) system.web section cannot be read and is $null.
    function Test-ExplicitMachineKey([string] $File) {
        $doc = Read-XmlSafe $File
        if ($null -eq $doc) { return $null }
        if ($doc.SelectNodes('//*[local-name()="system.web"][@configProtectionProvider]').Count -gt 0) { return $null }
        foreach ($node in $doc.SelectNodes('//*[local-name()="machineKey"]')) {
            foreach ($attr in 'validationKey', 'decryptionKey') {
                $value = $node.GetAttribute($attr)
                if ($value -and $value -notmatch '^\s*AutoGenerate') { return $true }
            }
        }
        return $false
    }

    $os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $w3svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $releaseState = Get-RegState 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'
    $release = if ($releaseState -match '^\d+$') { [int]$releaseState } else { $null }
    $http = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'

    $applications = New-Object System.Collections.Generic.List[object]
    $keyFiles = New-Object System.Collections.Generic.List[string]
    $recent = New-Object System.Collections.Generic.List[object]
    $configsChecked = 0

    # Machine-level configuration applies to every classic ASP.NET application.
    $machineConfigs = @()
    foreach ($fw in 'Framework', 'Framework64') {
        foreach ($name in 'web.config', 'machine.config') {
            $machineConfigs += Join-Path $windir "Microsoft.NET\$fw\v4.0.30319\Config\$name"
        }
    }
    foreach ($file in $machineConfigs) {
        if (-not [System.IO.File]::Exists($file)) { continue }
        $configsChecked++
        $result = Test-ExplicitMachineKey $file
        if ($result -eq $true) { $keyFiles.Add($file) }
        elseif ($null -eq $result) { $incomplete.Add("machine configuration not parsed: $file") }
    }

    $hostConfig = Join-Path $windir 'System32\inetsrv\config\applicationHost.config'
    $roots = New-Object System.Collections.Generic.List[string]
    if ($w3svc -or $TestRoot) {
        $cfg = Read-XmlSafe $hostConfig
        if ($null -eq $cfg) {
            $incomplete.Add('applicationHost.config not read; run as an administrator')
        } else {
            $appHost = $cfg.SelectSingleNode('/configuration/system.applicationHost')
            $poolDefaults = $appHost.SelectSingleNode('applicationPools/applicationPoolDefaults')
            # Without an explicit default, IIS 8 and later use no managed code.
            $defaultClr = if ($poolDefaults -and $poolDefaults.HasAttribute('managedRuntimeVersion')) { $poolDefaults.GetAttribute('managedRuntimeVersion') } else { '' }
            $pools = @{}
            foreach ($pool in $appHost.SelectNodes('applicationPools/add')) {
                $pools[$pool.GetAttribute('name')] = if ($pool.HasAttribute('managedRuntimeVersion')) { $pool.GetAttribute('managedRuntimeVersion') } else { $defaultClr }
            }
            $serverAppDefaults = $appHost.SelectSingleNode('sites/applicationDefaults')
            $serverPool = if ($serverAppDefaults -and $serverAppDefaults.HasAttribute('applicationPool')) { $serverAppDefaults.GetAttribute('applicationPool') } else { 'DefaultAppPool' }

            foreach ($site in $appHost.SelectNodes('sites/site')) {
                $siteDefaults = $site.SelectSingleNode('applicationDefaults')
                $sitePool = if ($siteDefaults -and $siteDefaults.HasAttribute('applicationPool')) { $siteDefaults.GetAttribute('applicationPool') } else { $serverPool }
                $bindings = @($site.SelectNodes('bindings/binding') | ForEach-Object { "$($_.GetAttribute('protocol')) $($_.GetAttribute('bindingInformation'))" })
                foreach ($app in $site.SelectNodes('application')) {
                    $poolName = if ($app.HasAttribute('applicationPool')) { $app.GetAttribute('applicationPool') } else { $sitePool }
                    $clr = if ($pools.ContainsKey($poolName)) { $pools[$poolName] } else { $null }
                    foreach ($vdir in $app.SelectNodes('virtualDirectory')) {
                        $raw = $vdir.GetAttribute('physicalPath')
                        $path = [Environment]::ExpandEnvironmentVariables($raw)
                        $local = Test-LocalPath $path
                        $applications.Add([pscustomobject]@{
                            Site                 = $site.GetAttribute('name')
                            Application          = $app.GetAttribute('path')
                            VirtualDirectory     = $vdir.GetAttribute('path')
                            PhysicalPath         = $path
                            AppPool              = $poolName
                            ManagedClrConfigured = if ($null -eq $clr) { 'unknown' } elseif ($clr) { $clr } else { 'none' }
                            Bindings             = $bindings
                            Inspected            = $local
                        })
                        if ($local) { if (-not $roots.Contains($path)) { $roots.Add($path) } }
                        else { $incomplete.Add("folder not inspected (not a local fixed path, or contains a link): $path") }
                    }
                }
            }
        }
    }

    # Bounded walk of each application folder: no link is followed, hidden
    # entries are included, and hitting the cap is reported.
    $extensions = @('.aspx', '.ashx', '.asmx', '.asp', '.dll')
    foreach ($root in $roots) {
        $seen = 0
        $queue = New-Object System.Collections.Generic.Queue[string]
        $queue.Enqueue($root)
        while ($queue.Count -gt 0) {
            $dir = $queue.Dequeue()
            try { $entries = [System.IO.DirectoryInfo]::new($dir).GetFileSystemInfos() }
            catch { $incomplete.Add("folder not readable: $dir"); continue }
            foreach ($entry in $entries) {
                $seen++
                if ($seen -gt $MaxFiles) { break }
                if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
                if ($entry -is [System.IO.DirectoryInfo]) { $queue.Enqueue($entry.FullName); continue }
                if ($entry.Name -ieq 'web.config') {
                    $configsChecked++
                    $result = Test-ExplicitMachineKey $entry.FullName
                    if ($result -eq $true) { $keyFiles.Add($entry.FullName) }
                    elseif ($null -eq $result) { $incomplete.Add("web.config not parsed or protected: $($entry.FullName)") }
                }
                if ($extensions -contains $entry.Extension.ToLowerInvariant() -and ($entry.CreationTime -ge $Since -or $entry.LastWriteTime -ge $Since)) {
                    $recent.Add([pscustomobject]@{ Path = $entry.FullName; Created = $entry.CreationTime.ToString('s'); Modified = $entry.LastWriteTime.ToString('s'); Size = $entry.Length })
                }
            }
            if ($seen -gt $MaxFiles) { $incomplete.Add("file cap of $MaxFiles reached under $root"); break }
        }
    }

    $hotfixes = $null
    try {
        $hotfixes = @(Get-HotFix -ErrorAction Stop |
            Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since } |
            ForEach-Object { [pscustomobject]@{ Id = $_.HotFixID; InstalledOn = $_.InstalledOn.ToString('yyyy-MM-dd'); Description = $_.Description } })
    } catch { $incomplete.Add('hotfix records not readable') }

    [pscustomobject]@{
        Computer                = $env:COMPUTERNAME
        Status                  = if ($incomplete.Count) { 'incomplete' } else { 'complete' }
        OsName                  = $os.ProductName
        OsBuild                 = if ($os) { "$($os.CurrentBuild).$($os.UBR)" } else { 'unknown' }
        Iis                     = if ($w3svc) { [string]$w3svc.Status } else { 'not installed' }
        NetFx4Release           = $releaseState
        NetFx4Version           = Get-NetFxLabel $release
        HttpSysEnableHttp2Tls       = Get-RegState $http 'EnableHttp2Tls'
        HttpSysEnableHttp2Cleartext = Get-RegState $http 'EnableHttp2Cleartext'
        HttpSysEnableHttp3          = Get-RegState $http 'EnableHttp3'
        Applications            = $applications.ToArray()
        ConfigFilesChecked      = $configsChecked
        ExplicitMachineKeyFiles = @($keyFiles | Sort-Object -Unique)
        RecentWebFiles          = $recent.ToArray()
        CbsHotfixesSinceStart   = $hotfixes
        Incomplete              = $incomplete.ToArray()
        Note                    = 'HttpSys values are registry settings ("absent" means the Windows default for this build). CbsHotfixesSinceStart lists CBS records only and does not establish patch status.'
    }
}

foreach ($computer in $ComputerName) {
    if ($computer -in @($env:COMPUTERNAME, 'localhost', '.')) {
        & $inspect -Since $Since -MaxFiles $MaxFiles -TestRoot $TestRoot
    } else {
        try {
            Invoke-Command -ComputerName $computer -ScriptBlock $inspect -ArgumentList $Since, $MaxFiles -ErrorAction Stop |
                Select-Object -Property * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
        } catch {
            [pscustomobject]@{ Computer = $computer; Status = 'unreachable'; Incomplete = @('PowerShell remoting failed') }
        }
    }
}
