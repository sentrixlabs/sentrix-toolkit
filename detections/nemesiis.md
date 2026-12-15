# NemesIIS, CVE-2026-142748

Hunting queries for NemesIIS, the unauthenticated code injection in classic ASP.NET on .NET Framework reachable through IIS. Microsoft rates it 9.8 and reports exploitation; CISA added it to the KEV catalog on 2026-12-09 with known ransomware use. ASP.NET Core is not affected.

Every query is a starting point. A match calls for an investigation; it does not prove exploitation, and no match does not clear a server (responders observed execution inside `w3wp.exe` with no child process).

## What to look for in requests

[Corelight](https://github.com/corelight/cve-2026-142748) publishes Zeek and Suricata rules for the raw request path. Its markers: non-canonical directory segments (3 dots or more, or 2 dots followed by spaces), typographic or fullwidth Unicode quotes (`%E2%80%9C`, `%E2%80%9D`, `%EF%BC%82`), the Unicode line separator (`%E2%80%A8`), VB code structures such as `Shared Sub New` or `#End ExternalSource`, `WinSxS`, and a cookieless `(...)` segment followed by backslash traversal. On HTTPS, apply them where traffic is decrypted (WAF, reverse proxy, load balancer). For network sensors, use Corelight's package directly.

## Microsoft Sentinel, IIS logs (W3CIISLog)

```kusto
W3CIISLog
| where TimeGenerated >= datetime(2026-12-08)
| extend chemin = tolower(csUriStem)
| where chemin contains "/.../" or chemin contains "/.. /"
    or chemin contains "%e2%80" or chemin contains "%ef%bc%82"
    or chemin contains "“" or chemin contains "”" or chemin contains "＂"
    or chemin contains "winsxs" or chemin contains "shared sub"
    or chemin contains "shared%20sub" or chemin contains "externalsource"
| project TimeGenerated, Computer, sSiteName, csMethod,
          csUriStem, csUriQuery, scStatus, cIP, csUserAgent
| order by TimeGenerated desc
```

## Microsoft Defender XDR, IIS worker starting a shell

Documented by [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748). Misses in-process execution.

```kusto
DeviceProcessEvents
| where Timestamp >= datetime(2026-12-08)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| project Timestamp, DeviceName, AccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          FileName, ProcessCommandLine, ProcessId
| order by Timestamp desc
```

## Microsoft Defender XDR, ASPX files written by the IIS worker

Web shells were reported by [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet).

```kusto
DeviceFileEvents
| where Timestamp >= datetime(2026-12-08)
| where ActionType in~ ("FileCreated", "FileModified")
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName endswith ".aspx"
| project Timestamp, DeviceName, ActionType, FolderPath, FileName,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Splunk, IIS logs

Field names assume `ms:iis:auto` index-time extraction (hyphens become underscores); adapt to your extraction.

```spl
sourcetype=ms:iis:auto earliest=12/08/2026:00:00:00
| eval chemin=lower(cs_uri_stem)
| where match(chemin, "/[.]{3,}/|/[.][.] /|%e2%80|%ef%bc%82|[“”＂]|winsxs|shared( |%20)sub|externalsource")
| table _time host cs_method cs_uri_stem cs_uri_query sc_status c_ip
| sort 0 - _time
```

## Splunk, process creation (Windows 4688 or Sysmon 1)

Restrict each event code to its source in your environment and adapt field names.

```spl
(EventCode=4688 OR EventCode=1) earliest=12/08/2026:00:00:00
| eval parent=lower(coalesce(ParentImage, ParentProcessName, Creator_Process_Name)),
       enfant=lower(coalesce(Image, NewProcessName, New_Process_Name))
| where match(parent, "(^|\\\\)w3wp[.]exe$")
    AND match(enfant, "(^|\\\\)(cmd|powershell|pwsh)[.]exe$")
| table _time host EventCode parent enfant
| sort 0 - _time
```

## Validation status

- KQL: checked with Microsoft's Kusto.Language analyzer against the table schemas published on Microsoft Learn (W3CIISLog for Sentinel, DeviceProcessEvents and DeviceFileEvents for Defender XDR). Not run against live data.
- SPL: reviewed, **not tested in Splunk**. Validate in your environment.

## Sources

- [Microsoft, CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Canadian Centre for Cyber Security, AL26-030](https://www.cyber.gc.ca/en/alerts-advisories/al26-030-critical-vulnerability-impacting-microsoft-net-framework-aspnet-cve-2026-142748)
- [Searchlight Cyber technical write-up](https://www.slcyber.io/research/nemesiis-writeup)
- [Corelight detections](https://github.com/corelight/cve-2026-142748)
- Sentrix article: [NemesIIS, patch IIS and hunt for intrusion](https://sentrix.ca/en/blog/nemesiis-patch-iis-and-hunt-for-intrusion)
- Inventory script: [`checkers/iis-aspnet-exposure`](../checkers/iis-aspnet-exposure)
