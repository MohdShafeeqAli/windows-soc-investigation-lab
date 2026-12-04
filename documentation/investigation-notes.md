# Investigation Notes

These notes document the repository owner's hands-on work in a controlled, single-machine Windows SOC home lab. The accompanying screenshots are the owner's captures and are shared as captured. The searches below are transcribed from the visible Splunk search bars in those screenshots; they are not newly invented examples.

This is a selected evidence record, not a complete inventory of all activities the repository owner performed. The additional activity beyond these screenshots remains the owner's work even where this file does not describe it.

The captured searches use the displayed `index=main` index and Windows event log sourcetypes. Results depend on the data and time range in the lab. The screenshots show Splunk searches and results; this document does not claim that the searches ran against a production environment.

## Windows Security log review

The screenshots show basic searches for successful logons (Event ID 4624) and failed logons (Event ID 4625):

### Successful logons — screenshot 03

```spl
index=main sourcetype="XmlWinEventLog:Security" 4624
| head 20
```

The detailed view in screenshot 11 extracts account, source address, logon type, workstation, process, and authentication package from the event XML:

```spl
index=main sourcetype="XmlWinEventLog:Security" 4624
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "Name='LogonType'>(?<LogonType>[^<]+)"
| rex field=_raw "Name='WorkstationName'>(?<WorkstationName>[^<]+)"
| rex field=_raw "Name='ProcessName'>(?<ProcessName>[^<]+)"
| rex field=_raw "Name='AuthenticationPackageName'>(?<AuthenticationPackageName>[^<]+)"
| table _time TargetUserName IpAddress LogonType WorkstationName ProcessName AuthenticationPackageName
| head 20
```

### Failed logons — screenshot 04

```spl
index=main sourcetype="XmlWinEventLog:Security" 4625
| head 20
```

The detailed view in screenshot 10 extracts the target account, source address and port, logon type, status, and substatus:

```spl
index=main sourcetype="XmlWinEventLog:Security" 4625
| rex field=_raw "Name='TargetUserName'>(?<TargetUserName>[^<]+)"
| rex field=_raw "Name='IpAddress'>(?<IpAddress>[^<]+)"
| rex field=_raw "Name='IpPort'>(?<IpPort>[^<]+)"
| rex field=_raw "Name='LogonType'>(?<LogonType>[^<]+)"
| rex field=_raw "Name='Status'>(?<Status>[^<]+)"
| rex field=_raw "Name='SubStatus'>(?<SubStatus>[^<]+)"
| table _time TargetUserName IpAddress IpPort LogonType Status SubStatus
| head 20
```

## Sysmon review

The screenshots show searches for Sysmon Event ID 1 (process creation) and Event ID 3 (network connection), followed by field extraction and review of process ancestry and network details.

### Process creation investigation — screenshot 09

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 1
| rex field=_raw "Name='ProcessGuid'>(?<ProcessGuid>[^<]+)"
| rex field=_raw "Name='ProcessId'>(?<ProcessId>[^<]+)"
| rex field=_raw "Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "Name='CommandLine'>(?<CommandLine>[^<]*)"
| rex field=_raw "Name='User'>(?<User>[^<]+)"
| rex field=_raw "Name='IntegrityLevel'>(?<IntegrityLevel>[^<]+)"
| rex field=_raw "Name='Hashes'>(?<Hashes>[^<]+)"
| rex field=_raw "Name='ParentProcessId'>(?<ParentProcessId>[^<]+)"
| rex field=_raw "Name='ParentImage'>(?<ParentImage>[^<]+)"
| table _time ProcessId Image CommandLine User IntegrityLevel Hashes ParentProcessId ParentImage
| head 25
```

### Network connections — screenshot 06

Screenshot 06 shows Event ID 3 results. The captured event XML includes process image, protocol, source and destination addresses, ports, and destination hostname/name. Screenshots 07 and 08 show extracted DNS and network fields. No separate SPL for those field extractions is included here because it is not visible in the supplied screenshots.

## Other screenshot-backed activities

The screenshot set also documents Sysmon DNS and network field review (screenshots 07–08), group membership changes (screenshot 13), a Defender process investigation (screenshot 14), and a PowerShell process investigation (screenshot 15). These are additional work areas beyond the SPL searches transcribed above. The captures support the activity descriptions, but do not show report exports or the SPL behind every view.

## Dashboard captured

Screenshot 16 shows a Splunk dashboard titled **Windows Security Monitoring**. Visible panels include failed login attempts by source IP, successful login count, failed versus successful logins, interactive logins versus failed attempts, most targeted usernames, failed logins by logon type, failed logins over time, and recent failed login events. The screenshot is evidence of the captured dashboard view, not a claim about an alerting or production monitoring deployment.

## Evidence

All screenshot references are in [../screenshots/](../screenshots/). Event counts and visible host or account details are specific to the captured lab data and time ranges.
