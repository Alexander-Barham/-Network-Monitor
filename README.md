# Network Monitor

A Python network monitor that checks configured hosts, records bandwidth and
device observations in SQLite, and provides a local dashboard. Use it only on
networks and systems you own or are authorized to monitor.

## Requirements

- Python 3
- Windows users: [Npcap](https://npcap.com/) is required for Scapy ARP discovery.
  Run the monitor with the permissions required by your Npcap installation if
  you enable subnet discovery.

## Setup

From the project directory, create and activate a virtual environment, then
install dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Create your local configuration by copying the example:

```powershell
Copy-Item config.example.json config.json
```

Edit `config.json` for your own environment. The example uses the reserved
documentation subnet `192.0.2.0/24`; replace it and the target with addresses
you are authorized to monitor. Leave `webhook_url` empty unless you want
alerts sent to a webhook. Do not commit `config.json`.

## Run

Start the monitor:

```powershell
python monitor.py
```

In another terminal, start the dashboard:

```powershell
python dashboard.py
```

Open <http://127.0.0.1:5000/> in your browser. The dashboard is bound to
localhost and reads the SQLite database created by the monitor. Stop either
process with `Ctrl+C`.

## Local files

The monitor creates `monitor.db` and `network_monitor.log` while running.
These, your local configuration, and Python environment are excluded from Git
by `.gitignore`.
