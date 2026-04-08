# Linux Agent for Lateral Movement Detection

## Requirements

- Python 3.6+
- psutil
- requests

## Installation

```bash
# Install dependencies
sudo apt install -y python3-psutil python3-requests

# Or using pip
pip3 install psutil requests
```

## Configuration

Edit `src/agent_main.py` and update the BACKEND_URL:

```python
BACKEND_URL = "http://<VAKADA_IP>:8001/api/v1"
```

Replace `<VAKADA_IP>` with your Windows machine's IP address.

## Running the Agent

```bash
# Run with sudo (required for auth log access)
sudo python3 -m src.agent_main
```

## Features

- Collects authentication events from `/var/log/auth.log`
- Monitors network connections with process information
- Sends telemetry to backend every 5 seconds
- Detects SSH login attempts (successful and failed)

## Troubleshooting

**Permission denied reading auth.log:**
- Run with `sudo`

**Cannot connect to backend:**
- Check BACKEND_URL is correct
- Verify Windows firewall allows port 8001
- Test: `curl http://<VAKADA_IP>:8001/health`

**No authentication events:**
- Ensure `/var/log/auth.log` exists
- Generate events by SSH login attempts
