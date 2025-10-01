# Wireshark VMF Lua Dissector

This repository provides a **Wireshark Lua dissector** for the **Variable Message Format (VMF)** protocol, based on **MIL-STD-2045-47001D** and **MIL-STD-6017**.  

The dissector dynamically parses the **Application Header** and extracts the **VMF Message Identification Group (G9)**.  
It displays the **Functional Area Designator (FAD)** and **Message Number** as a `Kxx.y` identifier.

## Features

- Implements the official header construction rules:
  - All fields concatenated **LSB-first** as per MIL-STD-2045-47001D.
  - Supports **Field Presence Indicators (FPI)**, **Group Presence Indicators (GPI)**, and **Group Repetition Indicators (GRI)**.
- Dynamically finds the **VMF Message Identification Group (G9)**.
- Shows `Kxx.y` message ID in both packet tree and Info column.
- Diagnostic mode: if parsing fails, the dissector shows **reasons** (e.g. `truncated`, `UMF not VMF`, `G9 not present`).
