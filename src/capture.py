import threading
import time
import random
from scapy.all import AsyncSniffer, Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw
from src.utils import is_admin

class PacketCapture:
    def __init__(self):
        self.packets = []
        self.sniffer = None
        self.running = False
        self.demo_mode = False
        self.lock = threading.Lock()
        self.packet_limit = 5000  # Limit to prevent memory issues in browser

    def start(self, interface=None, packet_filter=""):
        if self.running:
            return

        self.running = True
        
        # Clear packets on new start if desired, or keep appending. 
        # For this app, let's keep them unless manually cleared, but usually clear is expected.
        # self.packets = [] 

        if not is_admin():
            self.demo_mode = True
            self.thread = threading.Thread(target=self._generate_demo_traffic)
            self.thread.daemon = True
            self.thread.start()
        else:
            self.demo_mode = False
            self.sniffer = AsyncSniffer(
                iface=interface,
                filter=packet_filter,
                prn=self._process_packet,
                store=False
            )
            self.sniffer.start()

    def stop(self):
        self.running = False
        if self.sniffer:
            self.sniffer.stop()
            self.sniffer = None

    def clear(self):
        with self.lock:
            self.packets = []

    def _process_packet(self, packet):
        if not self.running:
            return
        with self.lock:
            if len(self.packets) >= self.packet_limit:
                self.packets.pop(0)
            self.packets.append(packet)

    def get_packets(self):
        with self.lock:
            return list(self.packets)

    def _create_fake_packet(self):
        # Generate random IPs
        src_ip = f"192.168.1.{random.randint(1, 255)}"
        dst_ip = f"10.0.0.{random.randint(1, 255)}"
        
        # Random protocol
        proto = random.choice(['TCP', 'UDP', 'ICMP', 'DNS', 'HTTP'])
        
        if proto == 'TCP':
            # HTTP often on TCP 80/443
            sport = random.randint(1024, 65535)
            dport = random.choice([80, 443, 22, 8080])
            pkt = Ether() / IP(src=src_ip, dst=dst_ip) / TCP(sport=sport, dport=dport, flags="PA") / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
        elif proto == 'UDP':
            pkt = Ether() / IP(src=src_ip, dst=dst_ip) / UDP(sport=random.randint(1024, 65535), dport=random.randint(1024, 65535)) / Raw(load=b"Some UDP Data")
        elif proto == 'ICMP':
            pkt = Ether() / IP(src=src_ip, dst=dst_ip) / ICMP()
        elif proto == 'DNS':
            pkt = Ether() / IP(src=src_ip, dst=dst_ip) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="www.google.com"))
        else:
             pkt = Ether() / IP(src=src_ip, dst=dst_ip) / TCP(dport=80) 

        pkt.time = time.time()
        return pkt

    def _generate_demo_traffic(self):
        while self.running:
            pkt = self._create_fake_packet()
            self._process_packet(pkt)
            
            # Vary speed
            time.sleep(random.uniform(0.05, 0.5))

