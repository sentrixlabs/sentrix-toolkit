# Builds a fake IIS configuration in a temporary folder, runs the checker
# against it with -TestRoot and verifies the results. Removes the folder at
# the end. Exit code 0 when every check passes.
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:TEMP ("iis-aspnet-fixture-" + [guid]::NewGuid().ToString('N'))
$script = Join-Path $PSScriptRoot '..\src\Test-IisAspNetExposure.ps1'
$failures = 0
function Check([string] $Name, [bool] $Ok) { if ($Ok) { "PASS $Name" } else { "FAIL $Name"; $script:failures++ } }
try {
    $win = Join-Path $root 'win'
    $sites = Join-Path $root 'sites'
    foreach ($d in "$win\System32\inetsrv\config", "$win\Microsoft.NET\Framework64\v4.0.30319\Config", "$sites\classic\sub", "$sites\core", "$sites\broken", "$sites\xxe") { New-Item -ItemType Directory -Force $d | Out-Null }
    @"
<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.applicationHost>
 <applicationPools><add name="ClassicPool" managedRuntimeVersion="v4.0" /><add name="CorePool" managedRuntimeVersion="" /><applicationPoolDefaults /></applicationPools>
 <sites>
  <site name="Classic" id="1"><application path="/" applicationPool="ClassicPool"><virtualDirectory path="/" physicalPath="$sites\classic" /></application>
   <bindings><binding protocol="https" bindingInformation="*:443:" /></bindings></site>
  <site name="Core" id="2"><application path="/" applicationPool="CorePool"><virtualDirectory path="/" physicalPath="$sites\core" /></application></site>
  <site name="Broken" id="3"><application path="/" applicationPool="ClassicPool"><virtualDirectory path="/" physicalPath="$sites\broken" /></application>
   <application path="/xxe" applicationPool="ClassicPool"><virtualDirectory path="/" physicalPath="$sites\xxe" /></application>
   <application path="/remote" applicationPool="Missing"><virtualDirectory path="/" physicalPath="\\fileserver\share\app" /></application></site>
 </sites></system.applicationHost></configuration>
"@ | Set-Content "$win\System32\inetsrv\config\applicationHost.config"
    '<configuration><system.web><machineKey validationKey="FIXTURESECRETKEY123" decryptionKey="FIXTURESECRETDEC456" /></system.web></configuration>' | Set-Content "$sites\classic\web.config"
    '<configuration><system.web><machineKey validationKey="AutoGenerate,IsolateApps" /></system.web></configuration>' | Set-Content "$sites\classic\sub\web.config"
    '<configuration><connectionStrings><add connectionString="Password=FIXTURESECRETPWD" /></connectionStrings><broken' | Set-Content "$sites\broken\web.config"
    "<?xml version=`"1.0`"?>`n<!DOCTYPE c [<!ENTITY x SYSTEM `"file:///c:/windows/win.ini`">]>`n<configuration><system.web><machineKey validationKey=`"&x;`" /></system.web></configuration>" | Set-Content "$sites\xxe\web.config"
    '<configuration />' | Set-Content "$win\Microsoft.NET\Framework64\v4.0.30319\Config\web.config"
    'x' | Set-Content "$sites\classic\shell.aspx"

    $Error.Clear()
    $r = & $script -TestRoot $win -Since (Get-Date).AddDays(-1)
    $json = $r | ConvertTo-Json -Depth 6
    $apps = @($r.Applications)
    Check 'five applications found' ($apps.Count -eq 5)
    Check 'classic pool reports v4.0' (($apps | Where-Object Site -eq 'Classic').ManagedClrConfigured -eq 'v4.0')
    Check 'core pool reports none' (($apps | Where-Object Site -eq 'Core').ManagedClrConfigured -eq 'none')
    Check 'missing pool reports unknown' (($apps | Where-Object Application -eq '/remote').ManagedClrConfigured -eq 'unknown')
    Check 'UNC path not inspected' (-not ($apps | Where-Object Application -eq '/remote').Inspected)
    Check 'only the explicit key file is listed' ((@($r.ExplicitMachineKeyFiles).Count -eq 1) -and ($r.ExplicitMachineKeyFiles[0] -like '*\classic\web.config'))
    Check 'malformed and DTD files reported incomplete' (@($r.Incomplete | Where-Object { $_ -like 'web.config not parsed*' }).Count -eq 2)
    Check 'recent aspx found' (@($r.RecentWebFiles | Where-Object { $_.Path -like '*shell.aspx' }).Count -eq 1)
    Check 'no secret in output' (-not ($json -match 'FIXTURESECRET|win\.ini|\[fonts\]'))
    Check 'no secret in $Error' (-not (($Error | Out-String) -match 'FIXTURESECRET'))
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failures) { "$failures check(s) failed"; exit 1 } else { 'All checks passed'; exit 0 }
