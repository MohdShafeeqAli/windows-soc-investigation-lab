Windows Security Monitoring and SOC Investigation Home Lab

1. Project Overview

I wanted to get some practical experience with SOC Analyst work instead of only learning the concepts theoretically. So I started building a small home lab where I could collect Windows logs, monitor system activities, analyse network traffic and try to identify different types of suspicious behaviour.

For this project, I mainly used Splunk, Sysmon and Wireshark. I used Splunk to collect and search Windows Security logs and Sysmon events. Sysmon helped me get more detailed information about process creation, network connections and DNS queries. I used Wireshark to capture network traffic and understand what was happening at the packet level.

I started with basic monitoring, like failed login attempts, and then moved towards more detailed investigations involving process execution, PowerShell activity, DNS queries and network connections.

One of the main things I wanted to understand was how different events could be connected during an investigation. For example, if I find a suspicious process, I wanted to know whether I could identify the process that started it, check whether it made any network connections and then investigate that connection further.

The project was built on my own Windows system, so the investigation environment was limited to a single endpoint. I also generated some activities myself to test whether my searches and detections were working.

2. Lab Environment and Tools

I used the following tools for the project.

Component

Purpose

Windows 11

Main system being monitored

Splunk Enterprise 10.6.1.1

Log collection, searching, monitoring and alerting

Sysmon 15.22

Detailed Windows activity monitoring

Wireshark

Network traffic capture and analysis

PowerShell

Running system commands and generating test activity

Splunk was running locally and I accessed its web interface through:

http://localhost:8000

I configured Sysmon to collect system activity and connected its Operational log channel to Splunk. I also configured Splunk to collect Windows Security logs.

The main data sources I worked with were:

Microsoft-Windows-Sysmon/Operational

Windows Security Event Logs

I used the main index for these events.

3. Windows Log Collection and Monitoring

Before starting the investigations, I wanted to make sure that Splunk was actually receiving the logs.

I configured the Windows Event Log inputs in Splunk's inputs.conf file.

The Sysmon configuration was:

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
renderXml = true

I also added the Windows Security log input:

[WinEventLog://Security]
disabled = 0
index = main
renderXml = true

After saving the configuration, I restarted the Splunk service and checked whether the events were being collected.

I used the following search:

index=main
| stats count by sourcetype source

This helped me understand how many events were coming from each source and which sourcetypes were available.

I also checked some important Sysmon Event IDs.

Event ID

Description

1

Process creation

3

Network connection

4

Sysmon service state change

5

Process termination

22

DNS query

255

Sysmon error

For Windows Security logs, I mainly focused on:

Event ID

Description

4624

Successful logon

4625

Failed logon

4634

Account logoff

4648

Logon using explicit credentials

4720

User account created

4722

User account enabled

4725

User account disabled

4726

User account deleted

4732

Member added to a security-enabled local group

One issue I noticed was that Splunk was not automatically extracting all the fields I needed from the XML event data. So I used rex to extract fields directly from _raw.

For example:

index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
"<EventID>3</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationPort'>(?<DestinationPort>[^<]+)</Data>"
| table _time Image DestinationIp DestinationPort

This allowed me to work with the extracted fields instead of having to read the complete XML content for every event.

4. Authentication Monitoring and Failed Login Investigation

4.1 Failed Login Attempts

I started with failed login attempts because this is one of the basic things a SOC Analyst needs to monitor.

Windows Security Event ID 4625 records failed logon attempts. I wanted to identify which accounts were receiving failed login attempts and where those attempts were coming from.

I used this search:

index=main sourcetype="XmlWinEventLog:Security"
"<EventID>4625</EventID>"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)</Data>"
| rex field=_raw "<Data Name='LogonType'>(?<LogonType>[^<]+)</Data>"
| rex field=_raw "<Data Name='Status'>(?<Status>[^<]+)</Data>"
| rex field=_raw "<Data Name='SubStatus'>(?<SubStatus>[^<]+)</Data>"
| rex field=_raw "<Data Name='ProcessName'>(?<ProcessName>[^<]+)</Data>"
| table _time TargetUserName LogonType Status SubStatus ProcessName

I checked the extracted fields to understand why the login attempts were failing.

During testing, I locked my Windows system and intentionally entered an incorrect password three times. I then checked the Security logs to see whether those attempts were recorded.

I found three failed login events:

01:18:55

01:18:57

01:18:58

All three events were related to my own Windows account.

The important details were:

Target username: Shafeeq

Logon Type: 2

Status: 0xc000006d

SubStatus: 0xc000006a

Source IP: 127.0.0.1

The status indicated an unsuccessful logon, while the SubStatus indicated an incorrect password.

Logon Type 2 represents an interactive logon. The source IP was 127.0.0.1, which is the loopback address of the local system.

Since I generated these attempts myself, I classified them as controlled test activity rather than an external attack.

4.2 Failed Login Count by Username

I also wanted to identify which usernames were receiving the highest number of failed login attempts.

index=main sourcetype="XmlWinEventLog:Security"
"<EventID>4625</EventID>"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)</Data>"
| stats count as FailedAttempts by TargetUserName
| sort - FailedAttempts

This search groups the events by username and counts the failures.

It is useful when investigating whether one particular account is receiving repeated login attempts.

4.3 Brute-Force Detection

After checking individual failed login events, I wanted to create a search that could identify repeated failures within a short period.

index=main sourcetype="XmlWinEventLog:Security"
"<EventID>4625</EventID>"
| rex field=_raw "<Data Name='TargetUserName'>(?<TargetUserName>[^<]+)</Data>"
| bin _time span=5m
| stats count as FailedAttempts by _time TargetUserName
| where FailedAttempts >= 3
| sort - _time

I used a five-minute time interval and a threshold of three failed attempts.

This search groups the failures into five-minute time buckets. If an account has three or more failed attempts in one bucket, it appears in the results.

I also created a Splunk alert named Brute Force Detection - IP.

The alert was tested using my controlled failed login attempts. I checked the alert history and confirmed that it had triggered.

One important thing I learned here is that repeated failed logins do not automatically mean brute force. The source IP, targeted account, timing and surrounding events need to be checked before deciding whether the activity is suspicious.

5. Splunk Security Monitoring Dashboard

After creating the authentication searches, I wanted to keep the important information in one place instead of running every search separately.

So I created a Classic Dashboard named Windows Security Monitoring.

I added eight panels to it.

Dashboard panels

Failed Login Attempts by Source IP

Successful Login Count

Failed vs Successful Logins

Interactive Logins vs Failed Attempts

Most Targeted Usernames

Failed Logins by Logon Type

Failed Logins Over Time

Recent Failed Login Events

For example, to show failed login attempts by source IP, I used:

index=main sourcetype="XmlWinEventLog:Security"
"<EventID>4625</EventID>"
| rex field=_raw "<Data Name='IpAddress'>(?<IpAddress>[^<]+)</Data>"
| where IpAddress!="-"
| stats count as FailedAttempts by IpAddress
| sort - FailedAttempts

For successful logins, I used:

index=main sourcetype="XmlWinEventLog:Security"
"<EventID>4624</EventID>"
| stats count as SuccessfulLogins

The successful login panel shows the number of successful logon events, not the number of unique human users. Windows also generates successful logon events for services and background activities.

I checked all eight panels after creating the dashboard and confirmed that the searches were returning results.

The dashboard gave me a better view of authentication activity and made it easier to identify unusual patterns.

6. Network Traffic Capture and Analysis Using Wireshark

After working with Windows logs in Splunk, I moved towards network traffic analysis.

I wanted to understand what actually happens when an application communicates with a server.

I started Wireshark and captured traffic from my Wi-Fi interface. During the capture, I opened Chrome and visited a website.

After stopping the capture, I started examining the packets.

I mainly focused on three sections of Wireshark:

Packet List

Packet Details

Packet Bytes

The Packet List showed the captured packets, while Packet Details helped me inspect the protocols and fields inside each packet. Packet Bytes showed the underlying hexadecimal and ASCII data.

6.1 DNS Analysis

I started with DNS because it is one of the first things that usually happens when an application tries to access a domain name.

I used:

dns

This displayed DNS requests and responses.

I checked fields such as:

Transaction ID

Flags

Questions

Answer RRs

Authority RRs

Additional RRs

I also examined an A record query.

An A record is used to resolve a domain name into an IPv4 address.

In one of the responses, I observed multiple answer records. I checked the returned IP addresses and the TTL values.

I also came across an IPv6 reverse DNS query ending in .ip6.arpa. This helped me understand how reverse DNS queries are represented in network traffic.

6.2 TCP Connection Analysis

I wanted to understand how a TCP connection is established.

I used the following filters:

Initial SYN:

tcp.flags.syn == 1 && tcp.flags.ack == 0

SYN-ACK:

tcp.flags.syn == 1 && tcp.flags.ack == 1

FIN packets:

tcp.flags.fin == 1

RST packets:

tcp.flags.reset == 1

The TCP connection establishment process involves three steps:

The client sends a SYN packet.

The server responds with SYN-ACK.

The client sends the final ACK.

I also examined TCP sequence numbers and acknowledgement numbers.

Later in the capture, I found packets containing application data. Some of the packets had the PSH and ACK flags set, which helped me understand how TCP carries data after the connection has been established.

I also examined FIN and ACK packets during connection termination.

6.3 HTTP Traffic Analysis

I used HTTP filters to identify requests and responses.

http.request

I also used:

http.request.method == "GET"

and:

http.request.method == "POST"

I selected some HTTP packets and used Follow TCP Stream to examine the communication between the client and the server.

I was able to see an HTTP GET request and an HTTP 200 OK response.

I checked the Host header, request URI, User-Agent, response status, Content-Type and Content-Length.

I also examined a Windows Update-related HTTP request that downloaded a CAB package. The response returned HTTP 200 OK and included the content length and content type.

This helped me understand how to inspect application-layer traffic instead of only looking at IP addresses and ports.

I also learned that HTTPS traffic is encrypted. Without suitable decryption, I cannot normally inspect the complete HTTP request and response content.

7. Controlled Network Traffic Generation

After learning the basic Wireshark filters, I wanted to generate some network activity myself so that I could identify it in the capture.

I used PowerShell and ran:

nslookup example.com

This generated a DNS lookup for example.com.

I then ran:

curl.exe -v http://example.com/

This generated an HTTP request.

In Wireshark, I used:

dns.qry.name == "example.com"

to identify the DNS query.

I also used:

http.request

to identify the HTTP request.

I selected the relevant TCP stream and checked the request and response.

The response showed HTTP 200 OK.

This was useful because I knew exactly which activity I had generated and could compare it with the packets captured by Wireshark.

8. Correlating Sysmon Events with Wireshark Traffic

One of the more interesting parts of the project was trying to connect endpoint activity with network activity.

Wireshark can show network packets, but it does not always tell me which application or process generated the traffic.

Sysmon can provide that process-level information.

I used curl to generate an HTTP request and then checked the related Sysmon events.

8.1 Process Creation

I searched for Sysmon Event ID 1.

index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
"<EventID>1</EventID>"
| rex field=_raw "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| table _time ProcessGuid CommandLine ParentImage

I found the curl process creation event.

The command line was:

"C:\WINDOWS\system32\curl.exe" -v http://example.com/

The parent process was PowerShell.

8.2 Network Connection

Next, I searched for Sysmon Event ID 3.

index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
"<EventID>3</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "<Data Name='SourceIp'>(?<SourceIp>[^<]+)</Data>"
| rex field=_raw "<Data Name='SourcePort'>(?<SourcePort>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)</Data>"
| rex field=_raw "<Data Name='DestinationPort'>(?<DestinationPort>[^<]+)</Data>"
| rex field=_raw "<Data Name='ProcessGuid'>(?<ProcessGuid>[^<]+)</Data>"
| search Image="*curl.exe" DestinationPort="80"
| table _time Image SourceIp SourcePort DestinationIp DestinationPort ProcessGuid
| sort - _time

I found a network connection generated by curl.

The destination port was 80, and the process GUID matched the curl process I had identified earlier.

I also compared the destination IP with the traffic shown in Wireshark.

The Sysmon process creation event and network connection event were separated by approximately 2.8 seconds.

This gave me a way to connect the process activity with the network activity.

The important part here was the ProcessGuid. It helped me identify events generated by the same process.

9. PowerShell System Discovery Investigation

I also wanted to understand how system discovery commands appear in Sysmon logs.

Attackers sometimes perform system discovery after gaining access to a machine. They may try to identify the current user, available accounts, network configuration and other system information.

I used some normal Windows commands to generate this type of activity.

whoami.exe /all
ipconfig.exe /all
net.exe user

These commands provide different types of system information.

whoami /all displays the current user identity, groups and privileges.

ipconfig /all displays network configuration.

net user displays local user accounts.

9.1 Identifying the Commands in Splunk

I used Sysmon Event ID 1 to identify the process creation events.

index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
"<EventID>1</EventID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)</Data>"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| search CommandLine="*whoami*" OR CommandLine="*ipconfig*" OR CommandLine="*net.exe*"
| table _time Image CommandLine ParentImage
| sort - _time

Initially, my search did not identify every net.exe event because the command line contained the executable path and quotation marks.

So I changed the search to use a broader pattern for net.exe.

After that, I was able to identify the events.

9.2 Grouping the Discovery Activity

I wanted to see whether multiple discovery commands were being executed by the same parent process.

I used:

index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" earliest=0
"<EventID>1</EventID>"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)</Data>"
| rex field=_raw "<Data Name='ParentProcessGuid'>(?<ParentProcessGuid>[^<]+)</Data>"
| eval DiscoveryType=case(
    like(CommandLine,"%whoami%"),"User Discovery",
    like(CommandLine,"%ipconfig%"),"Network Discovery",
    like(CommandLine,"%net.exe%"),"Account Discovery",
    true(),"Other"
)
| where DiscoveryType!="Other"
| bin _time span=10m
| stats dc(DiscoveryType) as DistinctActivities
        count as TotalCommands
        values(DiscoveryType) as Activities
        values(CommandLine) as Commands
        by _time ParentProcessGuid ParentImage
| where DistinctActivities>=3
| sort - _time

This search groups the commands by parent process and time interval.

I used dc(DiscoveryType) to count the number of different discovery activity types.

The search identified activity involving all three categories:

User Discovery

Network Discovery

Account Discovery

The parent process was PowerShell.

I also checked the ProcessGuid values to make sure the events were related to the same parent process.

9.3 Checking for Related Network Activity

After identifying the discovery commands, I wanted to know whether those processes also communicated with external systems.

I checked Sysmon Event ID 3 and Event ID 22 using the relevant ProcessGuid values.

I did not find matching network connection or DNS events for those specific processes.

This does not mean that the whole system had no network activity. It only means I did not find matching network or DNS events for the processes I investigated.

9.4 Detection and Alert Configuration

After verifying the search, I saved it as a Splunk alert named:

PowerShell Discovery Detection

I configured the alert to run on an hourly schedule and trigger when the search returned results.

I then generated the discovery commands again to check whether the search could identify fresh activity.

The search returned the three discovery categories under the same PowerShell parent process.

This helped me verify that the detection logic was working with the new events.

The alert was enabled. I had verified the search results, although I had not yet confirmed a separate scheduled alert trigger after enabling it.



# 10. Advanced Security Investigations Using Splunk

After setting up the basic monitoring and detection searches, I moved on to more detailed security investigations. The main purpose was not just to find suspicious events, but to understand what happened before and after an event and whether it was actually a security issue.

For each investigation, I followed the events through different stages. I started by identifying the activity, then checked the related accounts, source addresses, processes, network connections and other available evidence. I also checked for alternative explanations before deciding whether an activity was normal, suspicious or malicious.

I used the Windows Security logs, Sysmon events and network traffic captured through Wireshark. I used the relevant event IDs and correlated them wherever possible.

## 10.1 Investigating Password Spraying Activity

Password spraying is an attack where an attacker tries a small number of common passwords against many different user accounts. This is different from a normal brute-force attack, where multiple passwords are usually tried against one account.

I started this investigation by looking for failed login attempts using Windows Security Event ID 4625.

### Search 1: Finding failed login attempts

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4625
| table _time EventCode host _raw
| sort 0 _time
```

I used this search to identify failed authentication events and understand when they occurred. I did not immediately consider every failed login as an attack because incorrect passwords, forgotten credentials and background services can also generate these events.

The next step was to identify which accounts were being targeted and where the attempts were coming from.

### Search 2: Grouping failures by account and source address

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4625
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]LogonType['\"]>(?<LogonType>[^<]+)"
| stats count as FailedAttempts dc(TargetUserName) as TargetedAccounts values(TargetUserName) as Accounts values(LogonType) as LogonTypes by SourceIP
| sort - FailedAttempts
```

This search was important because the total number of failures alone does not tell me whether the activity was password spraying.

I checked how many different accounts were targeted by each source address. If one source address generated many failures against one account, it could indicate brute-force activity. If it generated a smaller number of failures across many accounts, password spraying became a possibility.

### Search 3: Checking the time distribution

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4625
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| bin _time span=5m
| stats count as FailedAttempts dc(TargetUserName) as UniqueAccounts values(TargetUserName) as Accounts by _time SourceIP
| sort 0 _time
```

I used this search to understand whether the failed logins were happening in a short period or were spread over a longer time.

This mattered because password spraying can be performed slowly to avoid triggering normal brute-force detection thresholds. A large number of failures in a short period may indicate automated activity, while smaller attempts spread over time may require a different investigation.

### Search 4: Checking whether any login succeeded

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4624
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]LogonType['\"]>(?<LogonType>[^<]+)"
| table _time TargetUserName SourceIP LogonType host
| sort 0 _time
```

Finding failed logins is only one part of the investigation. I also needed to check whether any authentication succeeded after the failures.

A successful login following repeated failures could indicate that the correct password was eventually found. However, I needed to compare the account, source address and event time before treating it as a successful compromise.

### Search 5: Checking the accounts for later activity

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4720 OR EventCode=4732 OR EventCode=4728)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]MemberName['\"]>(?<MemberName>[^<]+)"
| table _time EventCode SubjectUserName TargetUserName MemberName host _raw
| sort 0 _time
```

I used this search to check whether the accounts involved in the authentication activity had any important changes afterwards.

For example, I looked for account creation or group membership changes. These events could indicate that an attacker gained access and then tried to establish additional access.

I also kept in mind that Event ID 4732 is related to adding a member to a security-enabled local group, while Event ID 4728 is related to adding a member to a security-enabled global group.

### Investigation result

I used the failed login events to identify the authentication activity, then examined the account distribution, source addresses and time pattern. I also checked successful logins and later account changes.

The important point was that a high number of failed logins by itself was not enough to confirm password spraying. I needed to see whether multiple accounts were targeted from the same source and whether there was evidence of successful access afterwards.

**Final verdict:** I treated password spraying as a possible attack pattern only when the account distribution and timing supported it. If there was no evidence of successful access or suspicious follow-up activity, I did not treat the failed logins alone as proof of account compromise.

**MITRE ATT&CK:** T1110.003 – Password Spraying.

## 10.2 Investigating Successful Logins After Repeated Failures

In this investigation, I focused on a different question: whether a successful login happened after repeated failed attempts.

A failed login followed by a successful login can be important, but the events need to be examined in chronological order. I did not want to rely only on a count of successful and failed logins because aggregation does not show the exact sequence of events.

### Search 1: Finding accounts with repeated failed logins

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4625
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| stats count as FailedAttempts by TargetUserName SourceIP
| sort - FailedAttempts
```

I started by identifying accounts with repeated failures and the source addresses associated with them.

This gave me a starting point for selecting the accounts that needed further investigation.

### Search 2: Retrieving the successful and failed events together

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4625)
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]LogonType['\"]>(?<LogonType>[^<]+)"
| table _time EventCode TargetUserName SourceIP LogonType host
| sort 0 _time
```

This search allowed me to compare the failed and successful events directly.

I needed this because the first search only showed failed attempts. It could not tell me whether the same account later had a successful login.

### Search 3: Checking the logon type

I then examined the logon type to understand how the authentication happened.

Common logon types include:

- Type 2: Interactive logon.
- Type 3: Network logon.
- Type 5: Service logon.
- Type 7: Unlock workstation.
- Type 10: Remote interactive logon.

A successful Type 2 login could be a person logging into the local computer, while Type 10 could indicate a remote desktop session. Type 3 may be related to network authentication.

I did not consider a logon suspicious just because of its type. I used it together with the source address and surrounding activity.

### Search 4: Checking for logoff events

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4634)
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| table _time EventCode TargetUserName SourceIP host _raw
| sort 0 _time
```

I used this search to understand whether there was a corresponding logoff event after the successful login.

A logoff event can help establish the duration of a session, although it does not always provide a complete picture of the session. I also avoided assuming that the absence of a logoff event meant the account was still actively being used.

### Search 5: Checking for activity after the successful login

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4648 OR EventCode=4720 OR EventCode=4732 OR EventCode=4728)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| table _time EventCode SubjectUserName TargetUserName host _raw
| sort 0 _time
```

I used this search to look for explicit credential use and account or group changes after authentication.

Event ID 4648 is related to a logon attempt using explicit credentials. Events 4720 and 4732 can show account creation and local group membership changes.

These events helped me check whether the successful login was followed by activity that could indicate an attempt to gain more access.

### Investigation result

I compared the failed and successful events using the account name, source address, logon type and timestamps. I then checked for logoff activity and changes made after the successful login.

A successful login after failed attempts is an important indicator, but it is not automatically proof of a compromised account. The source, account owner, expected login behaviour and later activity all matter.

**Final verdict:** I considered the login suspicious when the successful authentication was linked to an unusual source or was followed by unexpected activity. If the login matched normal user behaviour and had no suspicious follow-up events, I treated it as a possible normal authentication issue rather than confirmed compromise.

**MITRE ATT&CK:** T1110 – Brute Force, where the failed authentication pattern supports it.

## 10.3 Investigating User Account Creation

Creating a new account is not always suspicious. Administrators and normal users may create accounts for legitimate reasons. However, an unexpected account creation can be an important security event, especially when the account is later given additional privileges.

I used Windows Security Event ID 4720 to investigate account creation.

### Search 1: Finding newly created accounts

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4720
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<CreatedBy>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<NewAccount>[^<]+)"
| table _time CreatedBy NewAccount host _raw
| sort 0 _time
```

This search helped me identify who created the account and which account was created.

I focused on the SubjectUserName because it identifies the account performing the action, while TargetUserName identifies the newly created account.

### Search 2: Checking whether the creator had a recent successful login

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4624
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]LogonType['\"]>(?<LogonType>[^<]+)"
| table _time TargetUserName SourceIP LogonType host
| sort 0 _time
```

I used this search to check the authentication activity of the account that created the new account.

The purpose was to understand whether the account creator had logged in normally or whether there were unusual authentication events before the account creation.

### Search 3: Checking whether the new account was enabled or disabled

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4722 OR EventCode=4725 OR EventCode=4726)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| table _time EventCode SubjectUserName TargetUserName host
| sort 0 _time
```

I checked these events to understand what happened to the account after it was created.

- Event ID 4722: Account enabled.
- Event ID 4725: Account disabled.
- Event ID 4726: Account deleted.

This was useful because an account might be created and then enabled or modified as part of a larger activity.

### Search 4: Checking group membership changes

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4732 OR EventCode=4728)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<ChangedBy>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<GroupName>[^<]+)"
| rex field=_raw "<Data Name=['\"]MemberName['\"]>(?<MemberName>[^<]+)"
| table _time EventCode ChangedBy GroupName MemberName host _raw
| sort 0 _time
```

I used this search to check whether the newly created account was added to any security-enabled groups.

This was an important step because creating an account and giving it additional privileges are two different activities. I wanted to know whether the account received access beyond the normal user level.

I also checked the raw event XML when necessary because the member information may appear as a SID rather than a readable username.

### Search 5: Checking whether the new account was used

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4625 OR EventCode=4634)
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| table _time EventCode TargetUserName SourceIP host
| sort 0 _time
```

I used this search to check whether the newly created account was used for authentication after it was created.

An account that was created but never used has a different investigation outcome from an account that was immediately used from an unusual source.

### Investigation result

I followed the account from its creation to its later activity. I checked the creator, authentication events, account status, group membership and whether the new account was used.

This gave me a better understanding of the complete account creation process instead of treating Event ID 4720 as an isolated event.

**Final verdict:** Account creation alone does not confirm malicious activity. It becomes more suspicious when the creator is unexpected, the account is used from an unusual source or it receives unexpected group membership or privileges.

**MITRE ATT&CK:** T1136.001 – Create Account: Local Account.

## 10.4 Investigating Privilege Escalation Through Group Membership Changes

For this investigation, I focused on detecting changes to security-enabled groups. An attacker who gains access to a normal account may try to add that account to a group with higher privileges.

I used Event ID 4732 for local security-enabled group membership changes and Event ID 4728 for global security-enabled group membership changes.

### Search 1: Finding group membership changes

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4732 OR EventCode=4728)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<ChangedBy>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<GroupName>[^<]+)"
| rex field=_raw "<Data Name=['\"]MemberName['\"]>(?<MemberName>[^<]+)"
| table _time EventCode ChangedBy GroupName MemberName host _raw
| sort 0 _time
```

I started by identifying which group was modified, who performed the change and which member was added.

This was important because I needed to distinguish the person performing the change from the account receiving the new group membership.

### Search 2: Checking whether the group was privileged

I examined the group name and its purpose before deciding whether the membership change was important.

For example, membership changes involving an Administrators group are more significant than changes involving an ordinary group with limited permissions.

I also checked the raw XML to make sure the member and group fields were interpreted correctly. The TargetUserName field identifies the group in these events, not necessarily the member being added.

### Search 3: Checking the account that performed the change

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4648)
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]IpAddress['\"]>(?<SourceIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]LogonType['\"]>(?<LogonType>[^<]+)"
| table _time EventCode TargetUserName SourceIP LogonType host
| sort 0 _time
```

I used this search to investigate how the account responsible for the group change had authenticated.

If the account had an unusual login before making the change, that could indicate that the group modification was part of a larger incident.

### Search 4: Checking whether the member was removed later

```spl
index=main sourcetype="XmlWinEventLog:Security" EventCode=4733
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<ChangedBy>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<GroupName>[^<]+)"
| rex field=_raw "<Data Name=['\"]MemberName['\"]>(?<MemberName>[^<]+)"
| table _time ChangedBy GroupName MemberName host
| sort 0 _time
```

Event ID 4733 records removal of a member from a security-enabled local group.

I checked this because a temporary privilege change might be made and then reversed. Looking only at the addition event would not show the complete timeline.

### Search 5: Checking later activity by the member

```spl
index=main sourcetype="XmlWinEventLog:Security" (EventCode=4624 OR EventCode=4648 OR EventCode=4720 OR EventCode=4732)
| rex field=_raw "<Data Name=['\"]SubjectUserName['\"]>(?<SubjectUserName>[^<]+)"
| rex field=_raw "<Data Name=['\"]TargetUserName['\"]>(?<TargetUserName>[^<]+)"
| table _time EventCode SubjectUserName TargetUserName host _raw
| sort 0 _time
```

I used this search to look for activity involving the account after the group membership change.

I wanted to know whether the account performed additional authentication or administrative actions after receiving the new permissions.

### Investigation result

I examined the group change, identified the actor and member, checked the actor's authentication and looked for later activity and possible removal of the membership.

This helped me understand whether the event was an expected administrative change or something that needed further investigation.

**Final verdict:** A group membership change is not automatically privilege escalation. It becomes suspicious when an unexpected account is added to a privileged group, especially when the change follows unusual authentication or is followed by unexpected administrative activity.

**MITRE ATT&CK:** T1098.007 – Additional Local or Domain Groups.

## 10.5 Investigating Suspicious PowerShell Execution

PowerShell is a normal Windows administration tool, but attackers can also use it to run commands, download files, execute scripts and collect system information.

I used Sysmon Event ID 1 to investigate process creation and examine the command line and parent process.

### Search 1: Finding PowerShell process executions

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| search Image="*powershell.exe"
| table _time Image CommandLine ParentImage host
| sort 0 _time
```

I started by identifying PowerShell executions and collecting their command lines and parent processes.

The command line was important because it showed what PowerShell was asked to do, while the parent process helped me understand which application started it.

### Search 2: Looking for suspicious command-line indicators

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| search Image="*powershell.exe"
| where match(CommandLine,"(?i)(-enc|-encodedcommand|-executionpolicy bypass|-windowstyle hidden|downloadstring|invoke-webrequest|frombase64string)")
| table _time Image CommandLine host
| sort 0 _time
```

I used this search to find PowerShell executions containing command-line options or functions that can appear in suspicious activity.

Some examples include:

- `-EncodedCommand`: Runs a Base64-encoded command.
- `-ExecutionPolicy Bypass`: Bypasses the normal PowerShell execution policy.
- `-WindowStyle Hidden`: Runs PowerShell with a hidden window.
- `DownloadString`: Can retrieve content from a remote location.
- `Invoke-WebRequest`: Can make web requests.
- `FromBase64String`: Converts Base64 data into bytes.

These indicators are useful, but none of them proves malicious activity by itself. Administrators and scripts can also use some of these options.

### Search 3: Investigating the parent process

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| search Image="*powershell.exe"
| table _time ParentImage Image CommandLine host
| sort 0 _time
```

I used this search to understand which application started PowerShell.

PowerShell started by a normal administration tool may be expected. However, PowerShell started by an unexpected application, such as an Office application or an unknown executable, deserves more attention.

I also checked the full executable path rather than relying only on the process name.

### Search 4: Checking child processes

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentProcessGuid['\"]>(?<ParentProcessGuid>[^<]+)"
| rex field=_raw "<Data Name=['\"]ProcessGuid['\"]>(?<ProcessGuid>[^<]+)"
| search ParentImage="*powershell.exe"
| table _time ParentImage Image ParentProcessGuid ProcessGuid host
| sort 0 _time
```

I checked whether PowerShell started other processes.

This was important because a suspicious PowerShell command may launch another executable or script interpreter. By following the parent and child processes, I could understand what happened after the initial command.

### Search 5: Checking PowerShell network activity

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationIp['\"]>(?<DestinationIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationHostname['\"]>(?<DestinationHostname>[^<]+)"
| search Image="*powershell.exe"
| table _time Image DestinationIP DestinationHostname DestinationPort host
| sort 0 _time
```

I used this search to check whether PowerShell made network connections.

A connection to an external destination shortly after a suspicious command could be important, especially if the command contained downloading or web request functions.

Sysmon Event ID 3 records network connection metadata when network connection monitoring is enabled. It does not provide the actual number of bytes transferred.

### Investigation result

I investigated the PowerShell command line, parent process, child processes and network activity.

I did not treat an encoded command or execution policy bypass as proof of malware. I needed to understand the complete process chain and whether the command performed unexpected actions.

**Final verdict:** PowerShell activity became suspicious when multiple indicators supported each other, such as an unexpected parent process, hidden execution, suspicious command arguments and unusual network connections.

**MITRE ATT&CK:** T1059.001 – PowerShell.

## 10.6 Investigating Suspicious Parent-Child Process Relationships

Process relationships can provide useful information about how an application was started and what it did afterwards.

For example, an Office application starting PowerShell, a browser starting an unknown executable or an archive utility launching a script interpreter may deserve investigation depending on the circumstances.

I used Sysmon Event ID 1 for this investigation.

### Search 1: Listing process creation events

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| table _time ParentImage Image CommandLine host
| sort 0 _time
```

I used this search to get an overview of the processes created on the system.

I focused on the parent and child process names because the relationship between them can reveal unusual execution behaviour.

### Search 2: Finding unusual parent-child combinations

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| where match(ParentImage,"(?i)(winword|excel|powerpnt|outlook|chrome|msedge|firefox|7zFM|winrar)") AND match(Image,"(?i)(powershell|cmd|wscript|cscript|mshta|rundll32)")
| table _time ParentImage Image CommandLine host
| sort 0 _time
```

This search focused on combinations that may need further investigation.

I used it as a starting point rather than a final detection. Some legitimate workflows can create these relationships, so I needed to check the command line and file paths.

### Search 3: Checking process paths and command lines

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name=['\"]CurrentDirectory['\"]>(?<CurrentDirectory>[^<]+)"
| rex field=_raw "<Data Name=['\"]User['\"]>(?<User>[^<]+)"
| table _time User Image CommandLine CurrentDirectory host
| sort 0 _time
```

I used this search to examine where the executable was running from, which user launched it and what command-line arguments were passed.

An executable running from an unusual location may be worth checking, but the location alone does not prove that the file is malicious.

### Search 4: Following the process using ProcessGuid

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]ProcessGuid['\"]>(?<ProcessGuid>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentProcessGuid['\"]>(?<ParentProcessGuid>[^<]+)"
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]ParentImage['\"]>(?<ParentImage>[^<]+)"
| table _time ProcessGuid ParentProcessGuid ParentImage Image host
| sort 0 _time
```

I used ProcessGuid and ParentProcessGuid to follow the process relationships more accurately.

Process IDs can be reused by Windows, so relying only on a PID can create confusion when investigating events over time. ProcessGuid provides a more useful identifier for correlating Sysmon process events.

### Search 5: Checking related network connections

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "<Data Name=['\"]ProcessGuid['\"]>(?<ProcessGuid>[^<]+)"
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationIp['\"]>(?<DestinationIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)"
| table _time ProcessGuid Image DestinationIP DestinationPort host
| sort 0 _time
```

I used this search to check whether the process involved in the investigation also created network connections.

When the ProcessGuid matched between process creation and network connection events, it helped me connect the process to its network activity.

### Investigation result

I examined the process tree, command lines, execution paths and related network connections. This helped me understand whether the process relationship was expected or unusual.

**Final verdict:** A parent-child relationship alone does not prove malicious activity. I considered it suspicious when the process combination was unusual and additional evidence, such as a suspicious command line, unexpected executable location or unusual network connection, supported the finding.

**MITRE ATT&CK:** The technique depends on the actual behaviour observed. For example, PowerShell execution may map to T1059.001.

## 10.7 Investigating Unusual Network Connections

In this investigation, I focused on network connections created by processes running on the Windows system.

Sysmon Event ID 3 can record network connection information, including the process image, destination IP, destination port and protocol when the relevant configuration is enabled.

### Search 1: Listing network connections

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationIp['\"]>(?<DestinationIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)"
| rex field=_raw "<Data Name=['\"]Protocol['\"]>(?<Protocol>[^<]+)"
| table _time Image DestinationIP DestinationPort Protocol host
| sort 0 _time
```

I started by listing the network connections and identifying which processes created them.

This gave me an overview of the network activity before narrowing the investigation to specific processes and destinations.

### Search 2: Identifying processes with frequent connections

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationIp['\"]>(?<DestinationIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)"
| stats count as Connections dc(DestinationIP) as UniqueDestinations values(DestinationPort) as Ports by Image
| sort - Connections
```

I used this search to identify processes generating frequent network connections and check how many different destinations they contacted.

A high number of connections may be normal for browsers, update services and other applications. I needed to understand the process behaviour rather than treating connection volume as suspicious by itself.

### Search 3: Investigating the destination addresses and ports

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationIp['\"]>(?<DestinationIP>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationHostname['\"]>(?<DestinationHostname>[^<]+)"
| rex field=_raw "<Data Name=['\"]DestinationPort['\"]>(?<DestinationPort>[^<]+)"
| stats count as Connections values(DestinationHostname) as Hostnames values(DestinationPort) as Ports by Image DestinationIP
| sort - Connections
```

I used this search to understand which destinations were contacted and which ports were involved.

I checked whether the destination and port matched the expected behaviour of the application. For example, web traffic commonly uses ports 80 and 443, but the port number alone cannot determine whether a connection is safe.

### Search 4: Checking the process creation event

```spl
index=main sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "<Data Name=['\"]ProcessGuid['\"]>(?<ProcessGuid>[^<]+)"
| rex field=_raw "<Data Name=['\"]Image['\"]>(?<Image>[^<]+)"
| rex field=_raw "<Data Name=['\"]CommandLine['\"]>(?<CommandLine>[^<]+)"
| table _time ProcessGuid Image CommandLine host
| sort 0 _time
```

I used this search to check how the process responsible for the connection was started.

This was useful because a network connection from a normal browser is different from a connection created by an unknown executable running from an unusual location.

### Search 5: Correlating network activity with Wireshark

I then used Wireshark to examine the captured traffic in more detail.

I checked:

- Source and destination addresses.
- Destination ports.
- DNS queries associated with the connection.
- TCP connection behaviour.
- Connection duration