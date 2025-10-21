# VM Authentication Failures — Sentinel Workbook + KQL

### 🔍 Summary
This project visualizes **failed login attempts targeting Virtual Machines (VMs)** within an Azure environment using **Microsoft Sentinel**.  
It correlates attacker IP addresses with their geographic locations through a **GeoIP lookup**, showing where attacks originate and how often they occur.

---

## Overview
This repo documents exactly what I did:
- Built a **Microsoft Sentinel Workbook** to visualize **failed login attempts to Virtual Machines (VMs)** on a **world map**.
- Wrote a **KQL** query over `DeviceLogonEvents` to identify and count failed logins per **source IP** and **geolocation**.
- Displayed results both as a **map** and a **table** for quick insight into attack patterns.

---

## Screenshots
- **Workbook world map**
 <img width="1646" height="996" alt="Screenshot 2025-10-21 165038" src="https://github.com/user-attachments/assets/b34c4bcd-c5e7-4a14-b25a-53a4757e48c8" />


- **KQL results table**
 <img width="2510" height="1090" alt="Screenshot 2025-10-21 164937" src="https://github.com/user-attachments/assets/820712aa-252b-4bf9-a815-f1781f2aafdd" />


---

## Environment
- **Platform**: Microsoft Sentinel (Azure)
- **Data Source**: `DeviceLogonEvents`
- **Workbook**: *VM Authentication Failures*
- **Time Range**: *Last 24 hours*

---

## KQL Used
```kusto
let GeoIPDB_FULL = _GetWatchlist("geoip");
DeviceLogonEvents
| where ActionType == "LogonFailed"
| order by TimeGenerated desc
| evaluate ipv4_lookup(GeoIPDB_FULL, RemoteIP, network)
| summarize LoginAttempts = count() by 
    RemoteIP, 
    City = cityname, 
    Country = countryname, 
    friendly_location = strcat(cityname, " (", countryname, ")"), 
    Latitude = latitude, 
    Longitude = longitude
