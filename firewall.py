from scapy.all import sniff
import json
from logger import log_packet

RULES_FILE = "rules.json"

def load_rules():
    with open(RULES_FILE, 'r') as f:
        return json.load(f)

def packet_filter(packet):
    rules = load_rules()
    ip_layer = packet.getlayer("IP")
if ip_layer:
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = packet.proto

        # Check IP block list
        if src_ip in rules["blocked_ips"] or dst_ip in rules["blocked_ips"]:
            log_packet(packet, reason="Blocked IP")
            return

        # Check protocol
        if str(proto) in rules["blocked_protocols"]:
            log_packet(packet, reason="Blocked Protocol")if packet.haslayer("TCP") or packet.haslayer("UDP"):
            sport = packet.sport
            dport = packet.dport

            if sport in rules["blocked_ports"] or dport in rules["blocked_ports"]:
                log_packet(packet, reason="Blocked Port")
                return

        print(f"[ALLOWED] {src_ip} -> {dst_ip}")
def start_firewall():
    print("Starting personal firewall...")
    sniff(prn=packet_filter, store=0)

if __name__ == "__main__":
    start_firewall()
