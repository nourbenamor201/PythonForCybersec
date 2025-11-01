from scapy import *

# read packets
packet = rdpcap('http.cap')

# look at first packet captured's content
p=packet[0]
p.show() # shows various layers + associated values

# send the packet to a port
p[TCP].dport = 8080
p.show()

# select specific pacekts
p= IP()/TCP()
