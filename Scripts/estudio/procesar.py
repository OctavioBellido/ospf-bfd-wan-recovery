#!/usr/bin/env python3
"""Reconstruye resultados y auditoría directamente de las capturas y diarios."""
import argparse
import csv
from datetime import datetime, timezone
import hashlib
import io
import itertools
import json
from pathlib import Path
import re
import subprocess

import networkx as nx
import numpy as np
import pandas as pd
from scapy.layers.inet import IP, ICMP
from scapy.layers.l2 import Ether
from scapy.utils import RawPcapReader

from campana import BACKUP, PROBE_ID, PROJECT

NS = 10**9
MS = 10**6
CONSECUTIVE = 5
CTRL_WINDOW = 3
SILENT_DEAD = {"A": 40., "B": 8., "C": .9}
TARGETS = {"r1": "10.173.104.0/24", "r4": "10.173.101.0/24"}
CONTROL_FIELDS = ("frame.time_epoch", "frame.interface_name", "frame.len", "ip.src",
                  "ip.dst", "ospf.msg", "bfd.sta", "bfd.diag")


def optional(value, digits=3):
    return None if value is None else round(value, digits)


def timestamp_ns(value):
    sec, frac = value.split(".")
    return int(sec)*NS + int(frac.ljust(9, "0")[:9])


def control(path):
    options = list(itertools.chain.from_iterable(("-e", field) for field in CONTROL_FIELDS))
    command = ["tshark", "-n", "-r", str(path), "-Y", "ospf || bfd", "-T", "fields",
               "-E", "header=y", "-E", "occurrence=f", *options]
    result = subprocess.run(command, text=True, capture_output=True, check=True, timeout=16)
    return [{"time_ns": timestamp_ns(row["frame.time_epoch"]), "interface": row["frame.interface_name"],
             "bytes": int(row["frame.len"]), "src": row["ip.src"], "dst": row["ip.dst"],
             "ospf_type": row["ospf.msg"], "bfd_state": row["bfd.sta"], "bfd_diag": row["bfd.diag"],
             "protocol": "BFD" if row["bfd.sta"] else "OSPF"}
            for row in csv.DictReader(io.StringIO(result.stdout), delimiter="\t")]


def echoes(path, identifier):
    sends, replies = {}, {}
    out_of_order, orphan, requests_duplicate = 0, 0, 0
    max_seq = -1
    with RawPcapReader(str(path)) as reader:
        if reader.linktype != 1:
            raise RuntimeError("Se esperaba PCAP Ethernet")
        fraction = 1 if reader.nano else 1000
        for raw, info in reader:
            if len(raw) < 42:
                continue
            pkt = Ether(raw)
            if ICMP not in pkt or IP not in pkt or pkt[ICMP].id != identifier:
                continue
            ip, icmp = pkt[IP], pkt[ICMP]
            stamp = info.sec * NS + info.usec * fraction
            seq = icmp.seq
            if icmp.type == 8 and ip.src == "10.173.101.2" and ip.dst == "10.173.104.2":
                if seq in sends:
                    requests_duplicate += 1
                else:
                    sends[seq] = stamp
            elif icmp.type == 0 and ip.src == "10.173.104.2" and ip.dst == "10.173.101.2":
                if seq not in sends:
                    orphan += 1
                    continue
                if seq not in replies:
                    out_of_order += seq < max_seq
                    max_seq = max(seq, max_seq)
                replies.setdefault(seq, []).append(stamp)
    assert len(sends) > 80, "Captura de sondas insuficiente"
    return [{"seq": seq, "tx_ns": tx, "rx_ns": replies.get(seq, [None])[0],
             "copies": len(replies.get(seq, ()))}
            for seq, tx in sorted(sends.items())], (out_of_order, orphan, requests_duplicate)


def timeline(log, lower, upper, restore, key="epoch_ns"):
    values = {}
    for kind in ("fib", "rib"):
        bounds = {}
        for router, hop in BACKUP.items():
            previous = lower
            for event in log:
                if event["event"] != kind+"_muestra" or event["router"] != router:
                    continue
                if event[key] < lower:
                    continue
                if event["inicio"][key] >= restore:
                    break
                success = (event["via"] == hop if kind == "fib" else
                           any(hop in line and line.startswith("O>") for line in event["selected"]))
                if success:
                    bounds[router] = (previous, event[key])
                    break
                previous = max(previous, event["inicio"][key])
        lo = max(row[0] for row in bounds.values()) if len(bounds)==2 else None
        hi = max(row[1] for row in bounds.values()) if len(bounds)==2 else None
        values[f"{kind}_lo_ms"] = optional(max(0, lo - upper)/MS if lo is not None else None)
        values[f"{kind}_hi_ms"] = optional(max(0, hi - lower)/MS if hi is not None else None)
        values[f"{kind}_width_ms"] = optional((hi-lo)/MS if hi is not None else None)
        for router, (a, b) in bounds.items():
            values[f"{kind}_{router}_lo_{key}"] = a
            values[f"{kind}_{router}_hi_{key}"] = b
    return values


def detect(attempt, meta, lower, restore):
    candidates = []
    for router, peer, peer_ip in (("r1", "2.2.2.2", "10.173.12.2"),
                                  ("r2", "1.1.1.1", "10.173.12.1")):
        for line in (attempt / f"{router}-frr.log").read_text().splitlines():
            match = re.search(r" (\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d+)?) (OSPF|BFD): ", line)
            if not match:
                continue
            internal = match[1]
            dt = datetime.strptime(internal[:19], "%Y/%m/%d %H:%M:%S").replace(tzinfo=timezone.utc)
            stamp = int(dt.timestamp())*NS + int(internal[19:].lstrip(".").ljust(9, "0"))
            if "." not in internal:
                header = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d+)Z", line)
                if not header:
                    continue
                stamp = int(datetime.fromisoformat(header[1]).replace(tzinfo=timezone.utc).timestamp())*NS
                stamp += int(header[2].ljust(9, "0")[:9])
            if not lower <= stamp < restore:
                continue
            if meta["scenario"] == "C" and meta["failure"] == "silent":
                matched = match[2] == "BFD" and peer_ip in line and (
                    "state down" in line.lower() or "down state" in line.lower() or
                    re.search(r"(->|to|:)\s*down\b", line, re.I))
            else:
                matched = match[2] == "OSPF" and peer in line and bool(
                    re.search(r"\bFull\s*(?:->|to)\s*(?:Deleted|Down)\b", line, re.I))
            if matched:
                candidates.append((stamp, router, line))
    return min(candidates) if candidates else (None, None, None)


def replies_after(packets, boundary, deadline):
    run = []
    for item in packets:
        if not boundary <= item["tx_ns"] < deadline:
            continue
        rx = item["rx_ns"]
        if rx is None or rx >= deadline or rx < item["tx_ns"]:
            run = []
            continue
        if run and item["seq"] != run[-1]["seq"] + 1:
            run = []
        run.append(item)
        if len(run) == CONSECUTIVE:
            return run[0]["rx_ns"], max(p["rx_ns"] for p in run)
    return None, None


def observations(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def monotonic_echoes(attempt, wire, begin, end):
    records = observations(attempt / "sondas-mono.log")
    tx = {row["seq"]:row["mono_ns"] for row in records if row["kind"]=="tx"}
    rx = {}
    high, reordered, orphan = 0, 0, 0
    for row in records:
        if row["kind"]!="rx":
            continue
        seq = row["seq"]
        if seq not in tx:
            orphan += 1
            continue
        if seq not in rx:
            reordered += seq<high
            high = max(seq,high)
        rx.setdefault(seq,[]).append(row["mono_ns"])
    wire_tx = {p["seq"] for p in wire}
    wire_rx = {p["seq"] for p in wire if p["rx_ns"] is not None}
    measured_tx = {seq for seq,stamp in tx.items() if begin <= stamp < end}
    measured_rx = {seq for seq,stamps in rx.items() if seq in measured_tx and stamps[0] < end}
    assert measured_tx and measured_tx <= wire_tx, "Faltan envíos del intervalo científico en PCAP"
    assert measured_rx <= wire_rx, "Faltan respuestas del intervalo científico en PCAP"
    return [dict(seq=seq,tx_ns=stamp,rx_ns=rx.get(seq,[None])[0],copies=len(rx.get(seq,())))
            for seq,stamp in sorted(tx.items())], (reordered,orphan,0)


def estimated_detection(log, lower, upper, restore):
    detected=[]
    for node in ("r1","r2"):
        previous=None
        for event in log:
            if event["event"]!="deteccion_muestra" or event["router"]!=node:
                continue
            before=event["inicio"]["mono_ns"]
            after=event["mono_ns"]
            if event["up"]:
                previous=before
            elif previous is not None and lower<=after<restore:
                detected.append((after,previous,node,event["peer"],event["evidencia"]))
                break
    if not detected:
        return None,None,None,None
    end,start,node,peer,detail=min(detected)
    return end,node,f"{node} {peer}: {detail or 'sesión o vecino ausente'}",max(0,start-upper)/MS


def analyze(attempt, packet_dir):
    meta = json.loads((attempt / "intento.json").read_text())
    outcome = json.loads((attempt / "fin.json").read_text())
    raw = observations(attempt / "eventos.jsonl")
    anchor = next(e for e in raw if e["event"] == "falla_aplicada")
    timed = "lower_mono_ns" in anchor
    clock_key = "mono_ns" if timed else "epoch_ns"
    log = sorted(raw,key=lambda e:e[clock_key])
    early,late, = (anchor["lower_"+clock_key],anchor["upper_"+clock_key])
    revert = next(e[clock_key] for e in log if e["event"] == "restauracion_inicio")
    offsets = [e["epoch_ns"] - e["mono_ns"] for e in log]
    wire, anomalies = echoes(attempt / "sondas.pcap", meta["icmp_id"])
    pcap_control = control(attempt / "control.pcapng")
    assert pcap_control and {entry["interface"] for entry in pcap_control} <= {"eth1", "eth2"}
    if timed:
        packets,anomalies = monotonic_echoes(attempt,wire,early-CTRL_WINDOW*NS,revert)
        ctrl=[dict(time_ns=e["mono_ns"],interface=e["interface"],protocol=e["kind"],
                   bytes=e["bytes"],src=e["src"],dst=e["dst"],
                   ospf_type=str(e["ospf_type"]) if e["ospf_type"] is not None else "")
              for e in observations(attempt/"control-mono.log") if e["kind"] in ("OSPF","BFD")]
        assert abs(len(ctrl)-len(pcap_control))<=max(12,.10*len(pcap_control)), "Sensor de control incongruente"
    else:
        packets,ctrl=wire,pcap_control
    assert "0 packets dropped by kernel" in (attempt / "tcpdump-ha.log").read_text()
    assert all(entry["protocol"] != "BFD" for entry in ctrl) or meta["scenario"] == "C"
    base = [item for item in packets if early-CTRL_WINDOW*NS <= item["tx_ns"] < early]
    assert len(base) > 75, "Cadencia insuficiente de sondas antes de la falla"
    base_rtt = [(item["rx_ns"]-item["tx_ns"])/MS for item in base if item["rx_ns"] is not None]
    if len(base_rtt) / len(base) < .97:
        raise RuntimeError("Pérdida excesiva previa a la inyección")
    interval = np.diff([item["tx_ns"] for item in base]) / MS
    window = [item for item in packets if late <= item["tx_ns"] < min(late+NS,revert)]
    assert len(window) >= 25, "Ventana insuficiente para la pérdida a 1 s"
    first, stable = replies_after(packets, late, min(revert, late+46*NS))
    if not outcome["alternate"]:
        # La conectividad observada sin confirmación del respaldo se conserva en el detalle.
        first, stable = None, None
    if timed:
        detected,detected_node,detected_line,detect_lo = estimated_detection(log,early,late,revert)
    else:
        detected,detected_node,detected_line = detect(attempt, meta, early, revert)
        detect_lo=None
    affected = [item for item in packets if late <= item["tx_ns"] < revert]
    counts = {"loss_1s_n":sum(item["rx_ns"] is None or item["rx_ns"] >= revert for item in window),
              "tx_1s_n":len(window),
              "loss_fault_n":sum(item["rx_ns"] is None or item["rx_ns"] >= revert for item in affected),
              "tx_fault_n":len(affected)}
    counts["loss_1s_pct"] = 100*counts["loss_1s_n"]/counts["tx_1s_n"]
    counts["loss_fault_pct"] = 100*counts["loss_fault_n"]/counts["tx_fault_n"]
    midpoint = (early+late)//2

    row = {k:meta[k] for k in ("slot_id","scenario","failure","block","order","lab","start","script_sha256")}
    row.update(attempt=attempt.name, source=str(attempt.relative_to(PROJECT)),
               outcome="recovered" if stable is not None else "censored",
               t0_lo_ns=early, t0_hi_ns=late, t_restore_ns=revert, clock_domain=clock_key,
               t0_lo_epoch_ns=anchor["lower_epoch_ns"], t0_hi_epoch_ns=anchor["upper_epoch_ns"],
               fault_width_ms=(late-early)/MS, clock_range_ms=(max(offsets)-min(offsets))/MS,
               recovery_ms=optional((first-midpoint)/MS if first is not None else None),
               recovery_lo_ms=optional(max(0,first-late)/MS if first is not None else None),
               recovery_hi_ms=optional((first-early)/MS if first is not None else None),
               stable_ms=optional((stable-midpoint)/MS if stable is not None else None),
               detection_ms=optional((detected-early)/MS if detected is not None else None),
               detection_lo_ms=optional(detect_lo),
               detection_node=detected_node, detection_raw=detected_line,
               cadence_ms=np.median(interval), cadence_p95_ms=np.quantile(interval,.95),
               rtt_mean_ms=np.mean(base_rtt), rtt_sd_ms=np.std(base_rtt,ddof=1),
               baseline_tx=len(base), baseline_rx=len(base_rtt),
               duplicates=sum(max(item["copies"]-1,0) for item in packets),
               out_of_order=anomalies[0], orphan_replies=anomalies[1], duplicate_requests=anomalies[2],
               bound_ms=46000 if stable is None else None,
               **counts, **timeline(log,early,late,revert,clock_key))

    for start, end, label in ((early-CTRL_WINDOW*NS, early,"base"),
                               (late,min(revert,late+2*NS),"early_fault")):
        for protocol in ("OSPF","BFD"):
            chosen = [x for x in ctrl if start <= x["time_ns"] < end and x["protocol"] == protocol]
            duration = (end-start)/NS
            prefix = label+"_"+protocol.lower()
            row[prefix+"_packets"] = len(chosen)
            row[prefix+"_bytes"] = sum(x["bytes"] for x in chosen)
            row[prefix+"_pps"] = len(chosen)/duration
            row[prefix+"_bps"] = 8*sum(x["bytes"] for x in chosen)/duration
    last_hello = max((x["time_ns"] for x in ctrl if x["interface"]=="eth1" and
                     x["src"]=="10.173.12.2" and x["ospf_type"]=="1" and x["time_ns"]<early),
                    default=None)
    row["hello_age_r1_ms"] = optional((midpoint-last_hello)/MS if last_hello is not None else None)
    last_bfd = max((x["time_ns"] for x in ctrl if x["interface"]=="eth1" and
                   x["src"]=="10.173.12.2" and x["protocol"]=="BFD" and x["time_ns"]<early),
                   default=None)
    row["bfd_age_r1_ms"] = optional((midpoint-last_bfd)/MS if last_bfd is not None else None)
    usage = [e for e in log if e["event"]=="recursos" and e[clock_key] < revert]
    loads = []
    for prev,current in itertools.pairwise(usage):
        j = np.array(current["cpu_jiffies"]) - prev["cpu_jiffies"]
        if j.sum():
            loads.append((j.sum()-j[3]-j[4])*100/j.sum())
    row["vm_cpu_peak_pct"] = max(loads,default=None)
    row["vm_mem_peak_mib"] = max(((e["memoria_bytes"]["MemTotal"]-e["memoria_bytes"]["MemAvailable"])/2**20
                                  for e in usage),default=None)
    row["vm_swap_peak_mib"] = max(((e["memoria_bytes"]["SwapTotal"]-e["memoria_bytes"]["SwapFree"])/2**20
                                  for e in usage),default=None)
    row["sondas_sha256"] = hashlib.sha256((attempt/"sondas.pcap").read_bytes()).hexdigest()
    row["control_sha256"] = hashlib.sha256((attempt/"control.pcapng").read_bytes()).hexdigest()
    pd.DataFrame(ctrl).to_csv(packet_dir/f"{meta['slot_id']}-control.csv",index=False)
    if timed:
        pd.DataFrame(pcap_control).to_csv(packet_dir/f"{meta['slot_id']}-control-pcap.csv",index=False)
    # Las columnas con marcas absolutas mantienen enteros incluso cuando falta una respuesta.
    df = pd.DataFrame(packets)
    df["rx_ns"] = pd.array([p["rx_ns"] for p in packets],dtype="Int64")
    df.to_csv(packet_dir/f"{meta['slot_id']}-sondas.csv",index=False)
    return row


def statistics(data, output):
    measures = ["recovery_ms","stable_ms","detection_ms","rib_hi_ms","fib_hi_ms","loss_1s_n",
                "loss_1s_pct","loss_fault_n","rtt_mean_ms","rtt_sd_ms","base_ospf_pps",
                "base_bfd_pps","base_ospf_bps","base_bfd_bps","early_fault_ospf_pps",
                "early_fault_bfd_pps","early_fault_ospf_bps","early_fault_bfd_bps",
                "vm_cpu_peak_pct","vm_mem_peak_mib","vm_swap_peak_mib","cadence_ms",
                "fault_width_ms","clock_range_ms"]
    rng=np.random.default_rng(33744)
    compiled=[]
    for (failure,scenario), group in data.groupby(["failure","scenario"]):
        for measure in measures:
            values=group[measure].dropna().to_numpy(float)
            if not len(values):
                continue
            low,hi = np.quantile(np.median(rng.choice(values,(10000,len(values))),axis=1),[.025,.975])
            q1,q3=np.quantile(values,[.25,.75])
            outside=values[(values<q1-1.5*(q3-q1)) | (values>q3+1.5*(q3-q1))]
            compiled.append(dict(failure=failure,scenario=scenario,metric=measure,n=len(values),
                               mean=np.mean(values),median=np.median(values),
                               sd=np.std(values,ddof=1) if len(values)>1 else None,iqr=q3-q1,
                               minimum=min(values),maximum=max(values),ci_low=low,ci_high=hi,
                               flagged_iqr=len(outside)))
    stats=pd.DataFrame(compiled)
    stats.to_csv(output/"resumen.csv",index=False)
    contrasts=[]
    for failure,group in data.groupby("failure"):
        grid=group.pivot(index="block",columns="scenario",values="recovery_ms")
        for a,b in (("A","B"),("B","C"),("A","C")):
            if not {a,b} <= set(grid.columns):
                continue
            both=grid[[a,b]].dropna().astype(float)
            if not len(both):
                continue
            diff=(both[a]-both[b]).to_numpy()
            low,hi=np.quantile(np.median(rng.choice(diff,(10000,len(diff))),axis=1),[.025,.975])
            med_a,med_b=both.median()
            contrasts.append(dict(failure=failure,baseline=a,treatment=b,n=len(diff),
                             median_before_ms=med_a,median_after_ms=med_b,
                             improvement_pct=(med_a-med_b)*100/med_a if med_a>0 else None,
                             median_paired_delta_ms=np.median(diff),bootstrap_low_ms=low,
                             bootstrap_high_ms=hi,probability_block_improves=np.mean(diff>0)))
    pd.DataFrame(contrasts).to_csv(output/"contrastes.csv",index=False)


def mathematical_model(output):
    graph=nx.Graph()
    for a,b,w in [("r1","r2",10),("r2","r4",10),("r1","r3",25),("r3","r4",25)]:
        graph.add_edge(a,b,weight=w)
    phases=[]
    for stage in ("normal","falla","restaurado"):
        if stage=="falla":
            graph.remove_edge("r1","r2")
        if stage=="restaurado":
            graph.add_edge("r1","r2",weight=10)
        for src,dst in [("r1","r4"),("r4","r1")]:
            path=nx.dijkstra_path(graph,src,dst,weight="weight")
            cost=nx.dijkstra_path_length(graph,src,dst,weight="weight")+1
            assert cost == (51 if stage=="falla" else 21)
            phases.append({"phase":stage,"src":src,"dst":dst,"path":path,"ospf_prefix_cost":cost})
    (output/"modelo_grafo.json").write_text(json.dumps(phases,indent=2)+"\n")


def main():
    helper=argparse.ArgumentParser(description=__doc__)
    helper.add_argument("phase",choices=("piloto","definitiva"))
    helper.add_argument("--serie",default="v1")
    helper.add_argument("--salida",type=Path)
    args=helper.parse_args()
    source=PROJECT/"Datos"/"Estudio_OSPF_BFD"/args.phase/args.serie
    output=args.salida or PROJECT/"Resultados"/"Estudio_OSPF_BFD"/args.phase/args.serie
    output.mkdir(parents=True,exist_ok=True)
    detail=output/"paquetes"
    detail.mkdir(exist_ok=True)
    rows, audit, signatures = [], [], set()
    plan=json.loads((source/"plan.json").read_text())
    for case in plan:
        slot=source/case["slot_id"]
        valid=[]
        for attempt in sorted(slot.glob("intento-*")):
            end=attempt/"fin.json"
            status=json.loads(end.read_text()) if end.exists() else {"status":"unfinished"}
            audit.append(dict(slot=case["slot_id"],attempt=attempt.name,**status))
            if (attempt / "incidencia_analisis.json").exists():
                audit[-1]["analysis_exclusion"] = json.loads((attempt / "incidencia_analisis.json").read_text())
            elif status["status"]=="complete":
                valid.append(attempt)
        if len(valid)>1:
            raise RuntimeError(f"Dos intentos válidos en {slot}")
        if valid:
            result=analyze(valid[0],detail)
            signature=(result["sondas_sha256"],result["control_sha256"])
            if signature in signatures:
                raise RuntimeError(f"Capturas duplicadas: {slot}")
            signatures.add(signature)
            rows.append(result)
            print(f"{result['slot_id']}: recuperación {result['recovery_ms']} ms",flush=True)
    (output/"intentos.json").write_text(json.dumps(audit,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    if rows:
        data=pd.DataFrame(rows)
        data.to_csv(output/"experimentos.csv",index=False)
        statistics(data,output)
        mathematical_model(output)
    print(f"Mediciones procesadas y auditadas: {len(rows)} de {len(plan)}",flush=True)


if __name__=="__main__":
    main()
