# Network Packet Analyzer

A dashboard that shows network traffic as it happens and warns about possible port scans.

AI wrote all of the code in this project.

**[Try it in the browser](https://akashscherian.github.io/akash-portfolio/#packets)** (a small version with simulated traffic)

## Run it

You need Python 3.10 or newer.

```bash
git clone https://github.com/akashscherian/Network-Packet-Analyzer.git
cd Network-Packet-Analyzer
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/streamlit run app.py
```

Press START. Without admin rights the app runs in demo mode and makes up its own packets, so nothing on your network is read.

To capture real traffic on macOS or Linux, start it with admin rights:

```bash
sudo venv/bin/streamlit run app.py
```

On Windows, install [Npcap](https://npcap.com/), use `venv\Scripts\` instead of `venv/bin/`, and open the terminal as administrator. Only capture traffic on networks you own or have permission to monitor.

## How it works

- `src/capture.py` collects packets with Scapy, or generates them in demo mode. It keeps the latest 5,000.
- `src/analysis.py` reads the addresses, ports and protocol from each packet and runs two checks:
  - possible port scan: one source has contacted more than 20 different ports
  - high traffic: one source has sent more than 1,000 packets
- `src/visualization.py` draws the Plotly charts for protocols, packets per second, top sources and top ports.
- `app.py` is the Streamlit page. You can also open single packets and download the capture as a `.pcap` file for Wireshark.

To check that everything is installed, run `venv/bin/python test_load.py`.

## Limits

- The two warnings are simple counts with no time window, so normal busy traffic can set them off.
- Protocols are mostly guessed from port numbers. Traffic on port 443 is shown as encrypted without checking.
- HTTPS and ICMP packets are hidden at first. Clear the protocol filter to see everything.
- Only IPv4 addresses are shown.
