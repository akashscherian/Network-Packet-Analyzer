import pandas as pd
from scapy.all import IP, TCP, UDP, ICMP, DNS, Raw
import datetime

def get_protocol_name(pkt):
    if TCP in pkt:
        if pkt[TCP].dport == 80 or pkt[TCP].sport == 80: return "HTTP"
        if pkt[TCP].dport == 443 or pkt[TCP].sport == 443: return "HTTPS"
        return "TCP"
    if UDP in pkt:
        if pkt[UDP].dport == 53 or pkt[UDP].sport == 53: return "DNS"
        return "UDP"
    if ICMP in pkt:
        return "ICMP"
    return "Other"

def parse_packet_data(pkt):
    """Extract structural data from a packet for DataFrame."""
    try:
        timestamp = datetime.datetime.fromtimestamp(float(pkt.time))
    except:
        timestamp = datetime.datetime.now()

    data = {
        "Timestamp": timestamp,
        "Source": "N/A",
        "Destination": "N/A",
        "Protocol": "Other",
        "Length": len(pkt),
        "Info": pkt.summary(),
        "Payload": "",
        "SrcPort": 0,
        "DstPort": 0,
        "Flag": None
    }

    if IP in pkt:
        data["Source"] = pkt[IP].src
        data["Destination"] = pkt[IP].dst
        data["Protocol"] = get_protocol_name(pkt)
    
    if TCP in pkt:
        data["SrcPort"] = pkt[TCP].sport
        data["DstPort"] = pkt[TCP].dport
        # Check for SYN Scan pattern (approximate)
        if pkt[TCP].flags == "S":
            data["Flag"] = "SYN"
            
    elif UDP in pkt:
        data["SrcPort"] = pkt[UDP].sport
        data["DstPort"] = pkt[UDP].dport
        
    if Raw in pkt:
        # Limit payload size for UI
        data["Payload"] = str(pkt[Raw].load)[:100]

    # Encryption flag (heuristic)
    data["Encrypted"] = data["Protocol"] in ["HTTPS", "SSH"] or data["DstPort"] == 443 or data["SrcPort"] == 443

    return data

def run_security_analysis(df):
    """Run aggregate analysis on the dataframe to find anomalies."""
    alerts = []
    
    if df.empty:
        return alerts

    # 1. Port Scan Detection: Single Source connecting to many Destination Ports
    if 'Source' in df.columns and 'DstPort' in df.columns:
        # Group by Source, count unique DstPorts
        # Filter out N/A IPs if any
        valid_df = df[df['Source'] != "N/A"]
        scan_candidates = valid_df.groupby('Source')['DstPort'].nunique()
        for src, count in scan_candidates.items():
            if count > 20: # Threshold
                alerts.append(f"Possible Port Scan detected from {src} (scanned {count} ports)")

    # 2. DDoS Detection: High packet rate from single source
    # Simple check: count packets in last chunk
    if 'Source' in df.columns:
        top_talkers = df['Source'].value_counts()
        if not top_talkers.empty:
            most_active = top_talkers.index[0]
            count = top_talkers.iloc[0]
            # Heuristic threshold based on capture window size (not perfect but indicative)
            if count > 1000: 
                alerts.append(f"High Traffic Volume from {most_active} ({count} packets) - Potential DoS")

    return alerts
