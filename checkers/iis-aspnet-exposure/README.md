# iis-aspnet-exposure

Read-only screening of IIS and classic ASP.NET servers for **NemesIIS** (CVE-2026-142748) and **iis2bleed** (CVE-2026-145705).

## What it reports

For each server, one object with:

- IIS (W3SVC) presence and state, Windows build;
- the .NET Framework 4.x release and version label;
- every IIS application, its application pool and whether the pool loads a .NET CLR (a screening indicator for classic ASP.NET, not proof that ASP.NET is used);
- the HTTP.sys registry settings for HTTP/2 and HTTP/3 (`absent` means the Windows default for the build);
- the configuration files that declare an explicit `machineKey` (path only, the value is never read out);
- `.aspx`, `.ashx`, `.asmx`, `.asp` and `.dll` files created or modified under the application folders since `-Since` (default 2026-12-08), as a hunting lead;
- the CBS hotfix records installed since `-Since`;
- everything it could not inspect, listed under `Incomplete`.

It does **not** decide whether a server is patched. Compare the build and updates with Microsoft's advisories for [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705).

## Guarantees

- Writes no file, changes no setting, sends nothing outside the PowerShell session.
- Never returns a key, password or connection string. Configuration files are parsed with DTDs prohibited, no resolver and a 10 MB cap; parse errors are reported without their text.
- Reads only local fixed-drive paths with no junction or symbolic link; UNC and mapped paths are listed as not inspected.
- Folder walks are capped (`-MaxFiles`, default 200,000 entries per application folder).

Reading files can still update access times or create audit events, as any read does. The output contains site names, bindings and folder paths: treat it as internal.

## Permissions

Local administrator on the inspected server. PowerShell remoting rights for `-ComputerName`.

## Usage

```powershell
# This server
.\src\Test-IisAspNetExposure.ps1 | Format-List

# Several servers, JSON for your own records
.\src\Test-IisAspNetExposure.ps1 -ComputerName web01, web02 | ConvertTo-Json -Depth 6
```

## Tests

`tests\Invoke-FixtureTest.ps1` builds a fake IIS configuration in a temporary folder (explicit key, AutoGenerate key, malformed file holding a secret, DTD/XXE attempt, UNC path, recent `.aspx`) and checks the results and that no secret reaches the output or `$Error`. It removes the temporary folder at the end.

Tested on Windows PowerShell 5.1 with the fixtures. Not yet run against every IIS configuration in the field: report issues through [SECURITY.md](../../SECURITY.md) or an issue.

## Related

- Hunting queries: [`detections/nemesiis.md`](../../detections/nemesiis.md), [`detections/iis2bleed.md`](../../detections/iis2bleed.md)
- Sentrix articles: [NemesIIS](https://sentrix.ca/en/blog/nemesiis-patch-iis-and-hunt-for-intrusion), [iis2bleed](https://sentrix.ca/en/blog/iis2bleed-http-sys-memory-disclosure)
