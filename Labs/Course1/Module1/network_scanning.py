from scapy.all import *

ports = [25,80,53,443,445,8080,8443] # Ports to check if they are open

def SynScan(host):
    # Perform a SYN send and look for ACK response, Half open connection here, incomplete handshake
    ans,unans = sr(IP(dst=host)/TCP(dport=ports,flags="S"),
                   # build the successive layers of the packet
                   # sport=XXXX sspecific ource port field can be added to analyze traffic
                   # dport: destination port
                   # flag specifies SYN flag
                   timeout=2,verbose=0
                   # timeout is wait for response
                   # verbose: provide just the results not details
                   ) # send packet and listen for responses
    print("Open ports at %s:" % host) # specify host we scanned
    for (s,r,) in ans:
        # loop over answered packets (open ports)
        if s.haslayer(TCP) and r.haslayer(TCP):
            if s[TCP].dport == r[TCP].sport:
                # verify that the response was received from the source port we've sent the packet to
                print(s[TCP].dport)
                # print which port is open

def DNSScan(host):
    # testing for application listening
    ans,unans = sr(IP(dst=host)/UDP(dport=53)/DNS(rd=1, # one query for the following domain
                                                  qd=DNSQR(qname="google.com")  # dns we're scanning
                                                  ),timeout=2,verbose=0)
    if ans:
        print("DNS Server at %s"%host)
    
host = "8.8.8.8"

SynScan(host)
DNSScan(host)
