# Windows Artifacts for Incident Response

In an incident response scenario, the following Windows artifacts should be collected to analyze and respond effectively:

## Process and Service Information

- **Running Processes**
```powershell
Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Format-Table -AutoSize
```

- **Running Services**
```powershell
Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName, StartName | Format-Table -AutoSize
```

- **Parent-Child Process Trees**
```powershell
$procs = Get-CimInstance Win32_Process
function Show-Tree($ppid,$indent="") {
  $procs | Where-Object { $_.ParentProcessId -eq$ppid -and $_.ProcessId -ne$ppid } | ForEach-Object {
    "$indent|-- [$($_.ProcessId)] $($_.Name) : $($_.CommandLine)"
    Show-Tree $_.ProcessId "$indent|   "
  }
}
$pids =$procs.ProcessId
$procs | Where-Object { $_.ParentProcessId -notin$pids -or $_.ParentProcessId -eq$_.ProcessId } | ForEach-Object {
  "[$($_.ProcessId)] $($_.Name) : $($_.CommandLine)"
  Show-Tree $_.ProcessId "    "
}
```

- **Integrity Hash of Background Executables**
```powershell
Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | Select-Object -ExpandProperty ExecutablePath -Unique | Get-FileHash -Algorithm SHA256
```

---

## Software and User Information

- **Installed Applications**
```powershell
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*, HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Sort-Object DisplayName
```

- **Local and Domain Users**
```powershell
# Local users and Administrators group members
Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordLastSet, SID
Get-LocalGroupMember -Group "Administrators"

# Domain users and Domain Admins (if domain-joined)
net user /domain
net group "Domain Admins" /domain
```

- **Unusual Authentications**
```powershell
# Query Security Event Log for Logon (4624), Failed Logon (4625), and Explicit Credentials (4648)
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4648} -MaxEvents 200 | Select-Object TimeCreated, Id, @{N='TargetUser';E={$_.Properties[5].Value}}, @{N='LogonType';E={$_.Properties[8].Value}}, @{N='SourceIP';E={$_.Properties[18].Value}}
```

- **Non-Standard Formatted Usernames**
```powershell
# Detect local usernames with trailing '$', leading/trailing whitespace, or non-ASCII characters
Get-LocalUser | Where-Object { $_.Name -match '\$$\vert{}^\s\vert{}\s$|[^\x20-\x7E]' } | Select-Object Name, Enabled, SID
```

---

## Network Information

- **Listening Ports and Associated Services**
```powershell
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess, @{N='ProcessName';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}} | Sort-Object LocalPort
```

- **Domain Name System (DNS) Resolution Settings and Static Routes**
```powershell
# DNS servers and local DNS resolver cache
Get-DnsClientServerAddress
Get-DnsClientCache

# Routing table and persistent static routes
Get-NetRoute | Format-Table -AutoSize
```

- **Established and Recent Network Connections**
```powershell
Get-NetTCPConnection -State Established,TimeWait,CloseWait | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, @{N='ProcessName';E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Name}}
```

---

## Persistence Mechanisms

- **Run Key and Other AutoRun Persistence Entries**
```powershell
$runKeys = @(
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
  "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
  "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
  "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce"
)
foreach ($key in$runKeys) { if (Test-Path $key) { Get-ItemProperty$key } }
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup", "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue
```

- **Scheduled Tasks**
```powershell
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | Select-Object TaskName, TaskPath, State, @{N='Execute';E={$_.Actions.Execute}}, @{N='Arguments';E={$_.Actions.Arguments}}
```

---

## Execution Artifacts

- **Artifacts of Execution (e.g., Prefetch, Shimcache)**
```powershell
# List Prefetch files ordered by most recent execution
Get-ChildItem C:\Windows\Prefetch\*.pf -ErrorAction SilentlyContinue | Select-Object Name, CreationTime, LastWriteTime, Length | Sort-Object LastWriteTime -Descending

# Export Shimcache (AppCompatCache) registry key for offline parsing
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" .\AppCompatCache.reg /y
```

- **Event Logs**
```powershell
# Export core EVTX logs for forensic analysis
New-Item -ItemType Directory -Path .\evtx_export -Force | Out-Null
wevtutil epl Security .\evtx_export\Security.evtx
wevtutil epl System .\evtx_export\System.evtx
wevtutil epl Application .\evtx_export\Application.evtx
wevtutil epl "Microsoft-Windows-PowerShell/Operational" .\evtx_export\PowerShell_Operational.evtx
wevtutil epl "Microsoft-Windows-Sysmon/Operational" .\evtx_export\Sysmon.evtx 2>$null
```

---

## Security Information

- **Anti-virus Detections**
```powershell
# Check Windows Defender status, threat detections, and Operational log events (1116/1117)
Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
Get-MpThreatDetection | Select-Object ThreatID, ProcessName, Resources, InitialDetectionTime, ActionSuccess
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117} -ErrorAction SilentlyContinue
```

These artifacts provide a foundation for identifying malicious activity and understanding the scope of the incident. Additional artifacts may be required depending on the nature of the incident.

---

## Additional Windows Artifacts for Incident Response

### Shortcut (LNK) Files
- LNK files store information about shortcuts created by users or programs. These can provide evidence about the execution of programs, their locations, and access timelines.
```powershell
$sh = New-Object -ComObject WScript.Shell
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\*.lnk", "C:\Users\*\Desktop\*.lnk" -ErrorAction SilentlyContinue | ForEach-Object {
  $lnk = $sh.CreateShortcut($_.FullName)
  [PSCustomObject]@{ LnkFile=$_.FullName; LastWrite=$_.LastWriteTime; Target=$lnk.TargetPath; Arguments=$lnk.Arguments }
}
```

### Recycle Bin
- Forensic data from the Recycle Bin can reveal deleted files' original locations, deletion timestamps, and the user who deleted the file. It can provide context for malicious data removal attempts.
```powershell
# List $I (metadata) and$R (deleted content) entries and copy Recycle Bin for offline parsing
Get-ChildItem 'C:\$Recycle.Bin' -Force -Recurse -ErrorAction SilentlyContinue | Select-Object FullName, Length, CreationTime, LastWriteTime
Copy-Item 'C:\$Recycle.Bin' -Destination .\RecycleBin_Dump -Recurse -Force -ErrorAction SilentlyContinue
```

### Browser Artifacts
- Browser history, cookies, and cache can shed light on web activity, including communication with external entities, data exfiltration, or phishing attempts. Relevant browsers include Chrome, Firefox, Edge, etc.
```powershell
$dest = ".\Browser_Artifacts"; New-Item -ItemType Directory -Path $dest -Force \vert{} Out-Null$paths = @(
  "AppData\Local\Google\Chrome\User Data\*\History",
  "AppData\Local\Google\Chrome\User Data\*\Network\Cookies",
  "AppData\Local\Microsoft\Edge\User Data\*\History",
  "AppData\Local\Microsoft\Edge\User Data\*\Network\Cookies",
  "AppData\Roaming\Mozilla\Firefox\Profiles\*\places.sqlite",
  "AppData\Roaming\Mozilla\Firefox\Profiles\*\cookies.sqlite"
)
Get-ChildItem "C:\Users" -Directory | ForEach-Object {
  $user =$_.Name; $root =$_.FullName
  foreach ($rel in$paths) {
    Get-ChildItem (Join-Path $root$rel) -ErrorAction SilentlyContinue | ForEach-Object {
      $browser = ($_.FullName -split '\\')[5]
      Copy-Item $_.FullName (Join-Path$dest "${user}_${browser}_$($_.Directory.Name)_$($_.Name)") -Force
    }
  }
}
```

### Registry
- The Windows Registry contains configuration settings and activity traces. Investigate keys related to persistence, application usage, or indicators of compromise, such as `Run` keys, `MountedDevices`, and `UserAssist`.
```powershell
# Inspect MountedDevices and UserAssist entries
Get-ItemProperty "HKLM:\SYSTEM\MountedDevices"
Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\*\Count" -ErrorAction SilentlyContinue | Get-ItemProperty

# Save core Registry hives for offline forensic analysis
reg save HKLM\SAM .\SAM.hiv /y
reg save HKLM\SYSTEM .\SYSTEM.hiv /y
reg save HKLM\SOFTWARE .\SOFTWARE.hiv /y
reg save HKLM\SECURITY .\SECURITY.hiv /y
```

### Jump Lists
- Jump Lists provide details about the most recently and frequently accessed files and programs. These are relevant for identifying user activity and uncovering potential malicious execution.
```powershell
Get-ChildItem "C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\*", "C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\*" -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime
```

These artifacts diversify incident response capabilities and are critical in understanding adversary techniques.

Ensure to collect these artifacts alongside previously identified categories during an incident investigation.
