# High-Performance SYN Scanner

A stealthy, high-performance TCP SYN port scanner written in Go. This scanner sends raw SYN packets without establishing full TCP connections, making it fast and less detectable than traditional port scanners.

## Features

- **Stealth Scanning**: Uses raw SYN packets (no full TCP handshake)
- **High Performance**: Concurrent worker pool architecture
- **Fast**: Can scan 1000+ ports in seconds
- **BPF Filtering**: Efficient packet filtering at kernel level
- **Cross-Platform**: Works on Linux, macOS, and Windows (with Npcap)

## Prerequisites

### Linux
```bash
sudo apt-get install libpcap-dev  # Debian/Ubuntu
# or
sudo yum install libpcap-devel    # RHEL/CentOS
```

### macOS
```bash
brew install libpcap
```

### Windows
1. Install [Npcap](https://npcap.com/)
2. During installation, check **"Install Npcap in WinPcap API-compatible Mode"**

## Installation

1. Clone or download this repository
2. Install dependencies:
```bash
go mod download
```

3. Build the scanner:
```bash
go build -o scanner scanner.go
```

## Usage

**Important**: This tool requires administrator/root privileges to access raw sockets.

### Basic Usage

```bash
sudo ./scanner -i eth0 -t 192.168.1.1 -l 192.168.1.15
```

### Full Options

```bash
sudo ./scanner [OPTIONS]

Options:
  -i string        Network interface (default: "eth0")
  -t string        Target IP address (required)
  -l string        Local IP address (required)
  -p int           Start port (default: 1)
  -P int           End port (default: 1024)
  -w int           Number of worker goroutines (default: 100)
  -timeout duration Scan timeout (default: 30s)
```

### Examples

Scan common ports (1-1024) on a target:
```bash
sudo ./scanner -i eth0 -t 192.168.1.1 -l 192.168.1.15
```

Scan specific port range:
```bash
sudo ./scanner -i wlan0 -t 10.0.0.1 -l 10.0.0.50 -p 8000 -P 8100
```

High-speed scan with more workers:
```bash
sudo ./scanner -i eth0 -t 192.168.1.1 -l 192.168.1.15 -w 200 -p 1 -P 65535
```

## How It Works

1. **Packet Crafting**: Manually constructs raw TCP packets with SYN flag set
2. **Raw Socket Injection**: Injects packets directly into the network interface
3. **Concurrent Workers**: Multiple goroutines send SYN packets simultaneously
4. **Listener Thread**: Single goroutine captures and analyzes responses
5. **Response Analysis**:
   - **SYN-ACK** = Port is OPEN
   - **RST** = Port is CLOSED
   - **No Response** = Port is FILTERED

## Architecture

```
┌─────────────┐
│   Main      │
│  (Manager)  │
└──────┬──────┘
       │
       ├───> Worker Pool (100+ goroutines)
       │     └───> Send SYN packets
       │
       └───> Listener (1 goroutine)
             └───> Capture SYN-ACK responses
```

## Performance

- **Speed**: Can scan 1000 ports in ~1-2 seconds (depending on network)
- **Concurrency**: Configurable worker pool (default: 100 workers)
- **Efficiency**: BPF filtering reduces CPU usage by filtering at kernel level

## Finding Your Network Interface

### Linux
```bash
ip link show
# or
ifconfig
```

### macOS
```bash
ifconfig
# Look for en0, en1, etc.
```

### Windows
```powershell
Get-NetAdapter
# or
ipconfig /all
```

## Finding Your Local IP

### Linux/macOS
```bash
ip addr show eth0
# or
ifconfig eth0
```

### Windows
```powershell
ipconfig
```

## Limitations

- Requires root/admin privileges
- MAC address resolution is simplified (uses broadcast for gateway)
- ARP resolution not fully implemented (uses fallback)
- May be detected by advanced IDS/IPS systems

## Legal Notice

**This tool is for authorized security testing only.** Unauthorized port scanning is illegal in many jurisdictions. Only scan systems you own or have explicit written permission to test.

## Troubleshooting

### "Error opening device"
- Ensure you're running with sudo/administrator privileges
- Verify the interface name is correct (`-i` flag)
- Check that libpcap/Npcap is installed

### "No open ports found"
- Target may be filtering SYN packets (firewall/IDS)
- Target may be down or unreachable
- Verify network connectivity with `ping`

### Slow scanning
- Increase worker count: `-w 200`
- Check network latency
- Verify BPF filter is working correctly

