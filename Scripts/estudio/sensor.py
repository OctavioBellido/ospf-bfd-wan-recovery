#!/usr/bin/env python3
"""Sondas ICMP y observación pasiva con reloj monotónico en namespaces del estudio."""
import argparse
import errno
import json
import selectors
import signal
import socket
import struct
import time

PERIOD_NS = 25_000_000
ID = 17304
PEER = "10.173.104.2"
LOCAL = "10.173.101.2"
RUNNING = True


def interrupt(*_):
    global RUNNING
    RUNNING = False


def write(record):
    print(json.dumps(record, separators=(",",":")), flush=True)


def checksum(data):
    total = sum(struct.unpack(f"!{len(data)//2}H",data))
    while total > 0xffff:
        total = (total & 0xffff)+(total >> 16)
    return (~total) & 0xffff


def query(seq):
    payload = struct.pack("!Q",seq) + bytes(48)
    plain = struct.pack("!BBHHH",8,0,0,ID,seq) + payload
    return plain[:2] + struct.pack("!H",checksum(plain)) + plain[4:]


def probe():
    with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP) as sock:
        sock.bind((LOCAL,0))
        sock.setblocking(False)
        due = time.monotonic_ns()
        seq=0
        with selectors.DefaultSelector() as wait:
            wait.register(sock,selectors.EVENT_READ)
            write({"kind":"ready","mono_ns":due})
            while RUNNING:
                now=time.monotonic_ns()
                if now>=due:
                    seq+=1
                    payload=query(seq)
                    lo=time.monotonic_ns()
                    sock.sendto(payload,(PEER,0))
                    hi=time.monotonic_ns()
                    write({"kind":"tx","seq":seq,"mono_ns":(lo+hi)//2,"span_ns":hi-lo,
                           "epoch_ns":time.time_ns()})
                    due+=PERIOD_NS
                    if due<=hi:
                        due=hi+PERIOD_NS
                timeout=max(0,(due-time.monotonic_ns())/1e9)
                for _,_ in wait.select(timeout):
                    try:
                        packet, addr=sock.recvfrom(2048)
                    except BlockingIOError:
                        continue
                    stamp=time.monotonic_ns()
                    ihl=(packet[0]&15)*4
                    if addr[0]!=PEER or len(packet)<ihl+16:
                        continue
                    kind,code,_, ident, number=struct.unpack_from("!BBHHH",packet,ihl)
                    if kind==0 and code==0 and ident==ID:
                        write({"kind":"rx","seq":number,"mono_ns":stamp,"epoch_ns":time.time_ns(),
                               "ttl":packet[8]})


def control():
    with selectors.DefaultSelector() as wait:
        inputs=[]
        try:
            for iface in ("eth1","eth2"):
                sock=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3))
                sock.bind((iface,3))
                sock.setblocking(False)
                wait.register(sock,selectors.EVENT_READ,iface)
                inputs.append(sock)
            write({"kind":"ready","mono_ns":time.monotonic_ns()})
            while RUNNING:
                for key,_ in wait.select(.1):
                    try:
                        frame,addr=key.fileobj.recvfrom(65536)
                    except BlockingIOError:
                        continue
                    except OSError as error:
                        if error.errno != errno.ENETDOWN:
                            raise
                        write({"kind":"carrier_event","mono_ns":time.monotonic_ns(),"interface":key.data})
                        continue
                    stamp=time.monotonic_ns()
                    if len(frame)<34 or frame[12:14]!=b"\x08\x00":
                        continue
                    protocol=frame[23]
                    ihl=(frame[14]&15)*4
                    layer4=14+ihl
                    if protocol==89:
                        kind="OSPF"
                    elif (protocol==17 and len(frame)>=layer4+8 and
                          struct.unpack_from("!H",frame,layer4+2)[0]==3784):
                        kind="BFD"
                    else:
                        continue
                    write({"kind":kind,"mono_ns":stamp,"epoch_ns":time.time_ns(),
                           "bytes":len(frame),"interface":key.data,
                           "src":socket.inet_ntoa(frame[26:30]),"dst":socket.inet_ntoa(frame[30:34]),
                           "direction":"out" if addr[2]==socket.PACKET_OUTGOING else "in",
                           "ospf_type":frame[layer4+1] if protocol==89 and len(frame)>layer4+1 else None})
        finally:
            for sock in inputs:
                sock.close()


if __name__=="__main__":
    signal.signal(signal.SIGINT,interrupt)
    signal.signal(signal.SIGTERM,interrupt)
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode",choices=("probe","control"))
    args=cli.parse_args()
    (probe if args.mode=="probe" else control)()
