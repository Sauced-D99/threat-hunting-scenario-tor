# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="400" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/Sauced-D99/threat-hunting-scenario-tor/blob/main/threat-hunting-scenario-tor-event-creation.md)

## Platforms and Languages Leveraged
- Windows 11 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Tor Browser

##  Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls because recent network logs show unusual encrypted traffic patterns and connections to known TOR entry nodes. Additionally, there have been anonymous reports of employees discussing ways to access restricted sites during work hours. The goal is to detect any TOR usage and analyze related security incidents to mitigate potential risks. If any use of TOR is found, notify management.

### High-Level TOR-Related IoC Discovery Plan

- **Check `DeviceFileEvents`** for any `tor(.exe)` or `firefox(.exe)` file events.
- **Check `DeviceProcessEvents`** for any signs of installation or usage.
- **Check `DeviceNetworkEvents`** for any signs of outgoing connections over known TOR ports.

---

## Steps Taken

### 1. Searched the `DeviceFileEvents` Table

Searched for any file that had the string "tor" in it and discovered what looks like the user "darius" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop, and the creation of a file called `tor-shopping-list.txt` on the desktop at `2026-12-12T10:14:37.0253546Z`. These events began at `2026-12-12T10:00:19.703253Z`.

**Query used to locate events:**

```kql
DeviceFileEvents  
| where DeviceName == "threat-hunt-lab"  
| where InitiatingProcessAccountName == "darius"  
| where FileName contains "tor"  
| where Timestamp >= datetime(2026-12-12T10:00:19.703253Z)  
| order by Timestamp desc  
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName
```
<img width="1212" alt="DeviceFileEvents results showing the Tor installer download and Tor files created on the desktop" src="images/01-device-file-events-tor.png">

---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-16.0.4.exe". Based on the logs returned, at `2026-12-12T10:04:03.2865171Z`, the user "darius" on the "threat-hunt-lab" device ran the file `tor-browser-windows-x86_64-portable-16.0.4.exe` from their Downloads folder, using the `/S` switch, which triggered a silent installation with no setup windows or prompts on screen. An earlier run of the same installer with no switches was also logged at `2026-12-12T10:02:56Z`.

**Query used to locate event:**

```kql
DeviceProcessEvents  
| where DeviceName == "threat-hunt-lab"  
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-16.0.4.exe"  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
```
<img width="1212" alt="DeviceProcessEvents results showing the Tor installer being run" src="images/02-device-process-events-installer.png">

---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user "darius" actually opened the TOR browser. There was evidence that they did open it at `2026-12-12T10:04:46.1361127Z`. There were several other instances of `firefox.exe` (TOR) as well as `tor.exe` spawned afterwards, with `tor.exe` starting at `2026-12-12T10:04:55Z`.

**Query used to locate events:**

```kql
DeviceProcessEvents  
| where DeviceName == "threat-hunt-lab"  
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine  
| order by Timestamp desc
```
<img width="1212" alt="DeviceProcessEvents results showing firefox.exe and tor.exe launched from the Tor Browser folder" src="images/03-device-process-events-tor-browser.png">

---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

Searched for any indication the TOR browser was used to establish a connection using any of the known TOR ports. At `2026-12-12T10:05:07.1066567Z`, about a minute after the silent install, user "darius" on the "threat-hunt-lab" device successfully established a connection to the remote IP address `37.143.117.173` on port `9050`. The connection was tagged with the random-looking hostname `https://www.oj4g66vjz7yhgolmygefgeyem.com`, which is typical of Tor: it generates fake "www.[random].com" hostnames to disguise its encrypted connections to relays as ordinary web traffic. Further connections followed to `15.204.141.14` on port `443` and to `217.154.169.30` on port `9001` (the default Tor relay port), along with local connections to `127.0.0.1` on port `9150`, Tor Browser's local SOCKS proxy.

**Query used to locate events:**

```kql
DeviceNetworkEvents  
| where DeviceName == "threat-hunt-lab"  
| where InitiatingProcessAccountName != "system"  
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")  
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "80", "443")  
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, RemoteUrl  
| order by Timestamp desc
```
<img width="1212" alt="DeviceNetworkEvents results showing successful connections over Tor ports 9050, 443, 9001 and 9150" src="images/04-device-network-events-tor-ports.png">

---

### 5. Searched the `DeviceFileEvents` Table for the TOR Shopping List

Searched for any file events involving the `tor-shopping-list` file. At `2026-12-12T10:14:37.0253546Z`, `tor-shopping-list.txt` was created on the desktop. At the same moment, `tor-shopping-list.lnk` was created in the user's `Recent` folder, which Windows does when a user opens or saves a file. No deletion of the file was found.

**Query used to locate events:**

```kql
DeviceFileEvents  
| where FileName contains "tor-shopping-list"  
| order by Timestamp desc
```
<img width="1212" alt="DeviceFileEvents results showing tor-shopping-list.txt and tor-shopping-list.lnk being created" src="images/05-device-file-events-shopping-list.png">

---

## Chronological Event Timeline 

### 1. File Download - TOR Installer

- **Timestamp:** `2026-12-12T10:00:19.703253Z`
- **Event:** The user "darius" downloaded a file named `tor-browser-windows-x86_64-portable-16.0.4.exe` to the Downloads folder.
- **Action:** File download detected.
- **File Path:** `C:\Users\Darius\Downloads\tor-browser-windows-x86_64-portable-16.0.4.exe`
- **SHA256:** `ef457b65ffcaeff5f5b54ca8e9c0feaf69e225dc1c571f508c6bf31472982578`

### 2. Process Execution - TOR Browser Installation

- **Timestamp:** `2026-12-12T10:04:03.2865171Z`
- **Event:** The user "darius" executed the file `tor-browser-windows-x86_64-portable-16.0.4.exe` in silent mode, initiating a background installation of the TOR Browser. An earlier run with no switches was logged at `2026-12-12T10:02:56Z`. Tor files, including `tor.exe` and the `Tor Browser.lnk` shortcut, were written to the desktop between `10:04:15Z` and `10:04:23Z`.
- **Action:** Process creation detected.
- **Command:** `tor-browser-windows-x86_64-portable-16.0.4.exe /S`
- **File Path:** `C:\Users\Darius\Downloads\tor-browser-windows-x86_64-portable-16.0.4.exe`

### 3. Process Execution - TOR Browser Launch

- **Timestamp:** `2026-12-12T10:04:46.1361127Z`
- **Event:** User "darius" opened the TOR browser. Subsequent processes associated with TOR browser, such as `firefox.exe` and `tor.exe`, were also created, indicating that the browser launched successfully. `tor.exe` started at `2026-12-12T10:04:55Z`.
- **Action:** Process creation of TOR browser-related executables detected.
- **File Path:** `C:\Users\Darius\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`

### 4. Network Connection - TOR Network

- **Timestamp:** `2026-12-12T10:05:07.1066567Z`
- **Event:** A network connection to IP `37.143.117.173` on port `9050` by user "darius" was established, tagged with the randomly generated hostname `www.oj4g66vjz7yhgolmygefgeyem.com`, confirming TOR browser network activity.
- **Action:** Connection success.

### 5. Additional Network Connections - TOR Browser Activity

- **Timestamps:**
  - `2026-12-12T10:05:09Z` - Connected to `15.204.141.14` on port `443`.
  - `2026-12-12T10:05:09Z` - Connected to `217.154.169.30` on port `9001`.
  - `2026-12-12T10:05:12Z` - Local connection to `127.0.0.1` on port `9150`.
  - `2026-12-12T10:10:49Z` - Local connection to `127.0.0.1` on port `9150`.
- **Event:** Additional TOR network connections were established, indicating ongoing activity by user "darius" through the TOR browser.
- **Action:** Multiple successful connections detected.

### 6. File Creation - TOR Shopping List

- **Timestamp:** `2026-12-12T10:14:37.0253546Z`
- **Event:** The user "darius" created a file named `tor-shopping-list.txt` on the desktop, potentially indicating a list or notes related to their TOR browser activities.
- **Action:** File creation detected.
- **File Path:** `C:\Users\Darius\Desktop\tor-shopping-list.txt`

---

## Summary

The user "darius" on the "threat-hunt-lab" device initiated and completed a silent installation of the TOR browser. They proceeded to launch the browser, establish connections within the TOR network, and created various files related to TOR on their desktop, including a file named `tor-shopping-list.txt`. This sequence of activities indicates that the user actively installed, configured, and used the TOR browser, likely for anonymous browsing purposes, with possible documentation in the form of the "shopping list" file.

---

## Response Taken

TOR usage was confirmed on the endpoint `threat-hunt-lab` by the user `darius`. The device was isolated, and the user's direct manager was notified.

---
