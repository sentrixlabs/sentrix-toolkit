# iis2bleed, CVE-2026-145705

Hunting queries for iis2bleed, an out-of-bounds read in the Windows HTTP.sys driver reachable with HTTP/2 or HTTP/3 range requests. Under specific IIS and classic ASP.NET conditions, leaked memory can include a `web.config` with an explicit `machineKey`. Microsoft rates it 7.5, exploitation status "No" at the time of writing; it is not in the CISA KEV catalog as of 2026-12-13.

A match does not prove that sensitive data was returned.

## IIS log pattern

These queries translate [Elastic's published rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_iis_http_sys_iis2bleed_memory_disclosure.toml): a `GET` for an IIS short file name (a tilde, 1 or 2 characters, a dot) answered `404` with Win32 status `0`, and a `GET` answered `206` with Win32 status `998`, from the same client IP to the same server IP within 30 seconds either way. Logging the `Range` header in a custom W3C field helps further.

## Microsoft Sentinel (W3CIISLog)

```kusto
let courts =
    W3CIISLog
    | where TimeGenerated >= datetime(2026-12-01)
    | where csMethod == "GET" and scStatus == "404" and scWin32Status == "0"
    | where csUriStem matches regex @"~.{1,2}\."
    | project TempsCourt = TimeGenerated, cIP, sIP, UriCourt = csUriStem;
W3CIISLog
| where TimeGenerated >= datetime(2026-12-01)
| where csMethod == "GET" and scStatus == "206" and scWin32Status == "998"
| join kind=inner courts on cIP, sIP
| where TempsCourt between ((TimeGenerated - 30s) .. (TimeGenerated + 30s))
| project TimeGenerated, TempsCourt, Computer, sSiteName, cIP, sIP,
          csUriStem, UriCourt, csUserAgent
| order by TimeGenerated desc
```

## Microsoft Defender XDR, IIS worker child processes

```kusto
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, FileName, ProcessCommandLine,
          AccountName
| order by Timestamp desc
```

## Microsoft Defender XDR, files written by the IIS worker

```kusto
DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Splunk, IIS logs

Field names assume `ms:iis:auto` index-time extraction; adapt to your extraction.

```spl
sourcetype=ms:iis:auto cs_method=GET earliest=12/01/2026:00:00:00
    ((sc_status=404 sc_win32_status=0) OR (sc_status=206 sc_win32_status=998))
| where sc_status=206 OR match(cs_uri_stem, "~.{1,2}[.]")
| eval t404=if(sc_status=404, _time, null())
| eventstats values(t404) as times_404 by c_ip s_ip
| where sc_status=206
| mvexpand times_404
| where abs(times_404 - _time) <= 30
| dedup _time c_ip s_ip cs_uri_stem
| table _time host c_ip s_ip cs_uri_stem sc_status sc_win32_status times_404
```

## Splunk, process creation (Windows 4688 or Sysmon 1)

```spl
((sourcetype="WinEventLog:Security" EventCode=4688) OR (sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1)) earliest=-7d
| eval parent_process=coalesce(ParentImage, ParentProcessName, Creator_Process_Name)
| eval child_process=coalesce(Image, NewProcessName, New_Process_Name)
| where match(lower(parent_process), "(^|\\\\)w3wp[.]exe$")
| table _time host EventCode parent_process child_process
```

## Validation status

- KQL: checked with Microsoft's Kusto.Language analyzer against the table schemas published on Microsoft Learn. Not run against live data.
- SPL: reviewed, **not tested in Splunk**. Validate in your environment.

## After patching

Patching does not invalidate keys that may already have leaked. Rotate explicit `machineKey` values and other secrets held in `web.config` on exposed servers. The inventory script lists the files that declare an explicit key: [`checkers/iis-aspnet-exposure`](../checkers/iis-aspnet-exposure).

## Sources

- [Microsoft, CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [Equixly research](https://equixly.com/blog/2026/12/08/iis2bleed-cve-2026-145705-how-an-http-sys-crash-became-rce-on-iis/)
- [Elastic detection rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_iis_http_sys_iis2bleed_memory_disclosure.toml)
- Sentrix article: [iis2bleed, HTTP.sys memory disclosure](https://sentrix.ca/en/blog/iis2bleed-http-sys-memory-disclosure)
