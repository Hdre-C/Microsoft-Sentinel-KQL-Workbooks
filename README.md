# Microsoft Sentinel — KQL Workbooks

**Microsoft Sentinel | Defender for Endpoint | KQL | Microsoft Azure**

## Project Overview

Developed security workbooks to investigate suspicious authentication and outbound network activity.

## Security Workbooks

| Workbook | Objective |
|---|---|
| [Inbound Authentication](InboundAuthentication.md) | Investigate unauthorized access and post-compromise activity |
| [Outbound C2 Communication](OutboundC2Communication.md) | Investigate potential command-and-control activity |

## Key Findings

### Inbound Authentication

- 72 authentication attempts: 33 successful and 39 failed.
- Unauthorized administrator access and remote command execution.
- Attempted Microsoft Defender tampering.
- Suspicious Startup folder and Windows service activity.

### Outbound C2 Communication

- Five PowerShell-initiated connections from a single endpoint.
- Suspicious destination received a risk score of 7/8.
- Network activity linked to suspicious payload download commands.
- Command-and-control communication remains unconfirmed.
