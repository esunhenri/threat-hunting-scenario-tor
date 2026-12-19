# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="400" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/esunhenri/threat-hunting-scenario-tor/blob/main/threat-hunting-scenario-tor-event-creation.md)

## Platforms and Languages Leveraged
- Windows 10 Virtual Machines (Microsoft Azure)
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

Searched for any file that had the string "tor" in it and discovered what looks like the user "esunh" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop, and the creation of a file called `tor-shopping-list.txt.lnk` on the desktop at `2026-12-18T23:38:15.5886816Z`. These events began at `2026-12-18T23:24:07.554615Z`.

**Query used to locate events:**

```kql
DeviceFileEvents  
| where DeviceName == "eric-vm-tor-tes"  
| where InitiatingProcessAccountName == "esunh"  
| where FileName contains "tor"   
| order by Timestamp desc  
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256 = InitiatingProcessAccountName
```
<img width="1015" height="566" alt="image" src="https://github.com/user-attachments/assets/cd960f28-32d8-4e50-9706-09a496b6e5d9" />

---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-16.0.4.exe". Based on the logs returned, at `2026-12-18T23:32:08.5317897Z`, "esunh" on the "eric-vm-tor-tes" device ran the file `tor-browser-windows-x86_64-portable-16.0.4.exe` from their Downloads folder, using a command that triggered a silent installation.

**Query used to locate event:**

```kql

DeviceProcessEvents  
| where DeviceName == "eric-vm-tor-tes"  
| where ProcessCommandLine contains "tor-browser-windows-x86_64-portable-16.0.4.exe"  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, ProcessCommandLine, SHA256
```
<img width="1206" height="74" alt="image" src="https://github.com/user-attachments/assets/6a58dbdf-4815-4239-af7c-9ca05e4b821c" />

---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user "esunh" actually opened the TOR browser. There was evidence that they did open it at `2026-12-18T23:32:32.6351633Z`. There were several other instances of `firefox.exe` (TOR) as well as `tor.exe` spawned afterwards.

**Query used to locate events:**

```kql
DeviceProcessEvents  
| where DeviceName == "eric-vm-tor-tes"  
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, ProcessCommandLine, SHA256
| order by Timestamp desc
```
<img width="1200" height="557" alt="image" src="https://github.com/user-attachments/assets/5b9e58fe-461d-43dc-8a4f-4d7ec2823eba" />

---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

Searched for any indication the TOR browser was used to establish a connection using any of the known TOR ports. At `2026-12-18T23:33:50.0780121Z`, "esunh" on the "eric-vm-tor-tes" device successfully established a connection to the remote IP address `152.53.132.95` on port `9001`. The connection was initiated by the process `tor.exe`, located in the folder `c:\users\esunh\desktop\tor browser\browser\torbrowser\tor\tor.exe`. There were a couple of other connections to sites over port `443` and port `80`.

**Query used to locate events:**

```kql
DeviceNetworkEvents  
| where DeviceName == "eric-vm-tor-tes"  
| where InitiatingProcessAccountName != "system"  
| where InitiatingProcessFileName in ("tor.exe", "firefox.exe")  
| where RemotePort in ("9001", "9030", "9040", "9050", "9051", "9150", "80", "443")  
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessFolderPath, RemoteUrl  
| order by Timestamp desc
```
<img width="1170" height="365" alt="image" src="https://github.com/user-attachments/assets/c736e274-a715-42c1-a694-5d2b896a565b" />

---

## Chronological Event Timeline 

### 1. File Download - TOR Installer

- **Timestamp:** `2026-12-18T23:24:07.554615Z`
- **Event:** The user "esunh" downloaded a file named `tor-browser-windows-x86_64-portable-16.0.4.exe` to the Downloads folder.
- **Action:** File download detected.
- **File Path:** `C:\Users\esunh\Downloads\tor-browser-windows-x86_64-portable-16.0.4.exe`

### 2. Process Execution - TOR Browser Installation

- **Timestamp:** `2026-12-18T23:32:08.5317897Z`
- **Event:** The user "esunh" executed the file `tor-browser-windows-x86_64-portable-16.0.4.exe` in silent mode, initiating a background installation of the TOR Browser.
- **Action:** Process creation detected.
- **Command:** `tor-browser-windows-x86_64-portable-16.0.4.exe /S`
- **File Path:** `C:\Users\esunh\Downloads\tor-browser-windows-x86_64-portable-16.0.4.exe`

### 3. Process Execution - TOR Browser Launch

- **Timestamp:** `2026-12-18T23:32:32.6351633Z`
- **Event:** User "esunh" opened the TOR browser. Subsequent processes associated with TOR browser, such as `firefox.exe` and `tor.exe`, were also created, indicating that the browser launched successfully.
- **Action:** Process creation of TOR browser-related executables detected.
- **File Path:** `C:\Users\esunh\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`

### 4. Network Connection - TOR Network

- **Timestamp:** `2026-12-18T23:33:50.0780121Z`
- **Event:** A network connection to IP `152.53.132.95` on port `9001` by user "esunh" was established using `tor.exe`, confirming TOR browser network activity.
- **Action:** Connection success.
- **Process:** `tor.exe`
- **File Path:** `C:\Users\esunh\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe`

### 5. Additional Network Connections - TOR Browser Activity

- **Timestamps:**
  - `2026-12-18T23:33:50.067864Z` - Connected to `192.42.116.165` on port `443`.
  - `2026-12-18T23:33:47.8592992Z` - Connected to `96.9.98.152` on port `443`.
  - `2026-12-18T23:35:09.7492602Z` - Connected to `109.70.100.245` on port `80`.
  - `2026-12-18T23:33:53.0715668Z` - Local connection to `127.0.0.1` on port `9150`.
- **Event:** Additional TOR network connections were established, indicating ongoing activity by user "esunh" through the TOR browser.
- **Action:** Multiple successful connections detected.

### 6. File Creation - TOR Shopping List

- **Timestamp:** `2026-12-18T23:38:15.5886816Z`
- **Event:** The user "esunh" created a file named `tor-shopping-list.txt.lnk` on the desktop, potentially indicating a list or notes related to their TOR browser activities.
- **Action:** File creation detected.
- **File Path:** `C:\Users\esunh\AppData\Roaming\Microsoft\Windows\Recent\tor-shopping-list.txt.lnk`

---

## Summary

The user "esunh" on the "eric-vm-tor-tes" device initiated and completed the installation of the TOR browser. They proceeded to launch the browser, establish connections within the TOR network, and created various files related to TOR on their desktop, including a file named `tor-shopping-list.txt.lnk`. This sequence of activities indicates that the user actively installed, configured, and used the TOR browser, likely for anonymous browsing purposes, with possible documentation in the form of the "shopping list" file.

---

## Response Taken

TOR usage was confirmed on the endpoint `eric-vm-tor-tes` by the user `esunh`. The device was isolated, and the user's direct manager was notified.

---
