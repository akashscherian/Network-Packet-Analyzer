# Network Packet Analyzer 🛡️

A powerful, real-time network traffic analysis tool built with Python, Scapy, and Streamlit. This application allows users to capture, inspect, and visualize network packets with a modern, user-friendly interface.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Streamlit](https://img.shields.io/badge/Streamlit-App-red)
![Scapy](https://img.shields.io/badge/Scapy-Packet%20Analysis-green)

## 🌟 Key Features

*   **Real-time Packet Capture**: Capture live network traffic from your network interface.
*   **Demo Mode**: Includes a simulation mode for safe testing without root privileges.
*   **Interactive Dashboard**: Visualize traffic using Plotly charts (Protocol distribution, Traffic over time, Top talkers).
*   **Packet Inspection**: Deep dive into individual packets to view headers and raw payloads.
*   **Filtering**: Filter traffic dynamically by protocol (TCP, UDP, DNS, HTTP, etc.).
*   **Security Analysis**: Automatic detection of suspicious patterns, potentially unencrypted traffic, and other anomalies.
*   **PCAP Export**: Save captured sessions to `.pcap` files for analysis in other tools like Wireshark.

## 🛠️ Prerequisites

*   **Operating System**: macOS, Linux, or Windows.
    *   *Note for Windows users*: You may need to install [Npcap](https://npcap.com/).
*   **Python**: Version 3.10 or higher.

## 📦 Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/akashscherian/Network-Packet-Analyzer.git
    cd Network-Packet-Analyzer
    ```
2.  **Install Dependencies**:
    It is recommended to use a virtual environment.
    ```bash
    pip install -r requirements.txt
    ```

## 🚀 Usage

There are two ways to run the application, depending on your needs:

### 1. Live Capture Mode (Recommended)
To capture **real network traffic** from your Wi-Fi or Ethernet interface, the application requires **root/administrator privileges** to access the network card in promiscuous mode.

**On macOS/Linux:**
```bash
sudo streamlit run app.py
```
*You will be prompted to enter your system password.*

**On Windows:**
Run your terminal or command prompt as **Administrator**, then execute:
```bash
streamlit run app.py
```

### 2. Demo Mode (Restricted)
If you run the app without root privileges, it will automatically enter **Demo Mode**. In this mode, it captures no real data but generates simulated "dummy" traffic so you can safely explore the UI and features.

```bash
streamlit run app.py
```

## 📂 Project Structure

```
Network-Packet-Analyzer/
├── app.py                  # Main Streamlit application entry point
├── requirements.txt        # Python dependencies
├── start_app.sh            # Helper script to run the app
├── README.md               # Project documentation
└── src/                    # Source code modules
    ├── analysis.py         # Packet parsing and logic
    ├── capture.py          # Scapy capture management
    ├── visualization.py    # Plotly chart generation
    └── utils.py            # Utility functions (admin checks, etc.)
```

## ⚠️ Troubleshooting

**"Permission Denied" or "could not open /dev/bpf0"**
*   This error occurs on macOS when Streamlit tries to access network interfaces without root permissions.
*   **Fix**: Stop the app (Ctrl+C) and run it again with `sudo`.

**"Scapy not found"**
*   Ensure you have installed the requirements using `pip install -r requirements.txt`.

## 🤝 Contributing
Feel free to open issues or submit pull requests for new features, additional protocol parsers, or UI improvements.
