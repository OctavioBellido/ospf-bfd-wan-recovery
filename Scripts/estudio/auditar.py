#!/usr/bin/env python3
"""Auditoría técnica y aritmética con cruces independientes de los resultados publicados."""
import argparse
from collections import Counter
import csv
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import statistics
import subprocess

PROJECT=Path(__file__).resolve().parents[2]
STUDY="Estudio_OSPF_BFD"
ROUTES={"r1":("10.173.104.0/24","10.173.12.2","10.173.13.2"),
        "r4":("10.173.101.0/24","10.173.24.1","10.173.34.1")}


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def rows(path):
    with path.open(encoding="utf8",newline="") as stream:
        return list(csv.DictReader(stream))


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def current_route(text,prefix,cost,hop):
    return any(line.startswith("O>") and all(fragment in line for fragment in
               (prefix,f"[110/{cost}]",f"via {hop},")) for line in text.splitlines())


def verify_trial(path,row):
    meta=load(path/"intento.json")
    state=load(path/"fin.json")
    events=[json.loads(line) for line in (path/"eventos.jsonl").read_text().splitlines()]
    assert state["status"]=="complete" and meta["slot_id"]==row["slot_id"]
    assert all(sha(path/"config"/name)==digest for name,digest in meta["files_sha256"].items())
    assert sha(path/"sondas.pcap")==row["sondas_sha256"]
    assert sha(path/"control.pcapng")==row["control_sha256"]
    assert len({ns for _,ns in load(path/"namespaces.json").values()})==6
    before,during,after=(load(path/f"estado-{phase}.json") for phase in ("antes","durante","despues"))
    for name in before:
        for snap in (before,after):
            assert snap[name]["show ip ospf neighbor"].count("Full/")==2
            if row["scenario"]=="C":
                assert snap[name]["show bfd peers"].count("Detection timeout: 900ms")==2
            else:
                assert "bfdd" not in snap[name]["show watchfrr"]
    for name,(prefix,direct,alternative) in ROUTES.items():
        for snap in (before,after):
            assert current_route(snap[name]["show ip route"],prefix,21,direct), (path,name,snap[name]["show ip route"])
        if state["alternate"]:
            assert current_route(during[name]["show ip route"],prefix,51,alternative)
    link=next(e["interfaces"] for e in events if e["event"]=="estado_enlace_en_falla")
    qdiscs=[e["output"] for e in events if e["event"]=="qdisc"]
    if row["failure"]=="silent":
        assert all({"UP","LOWER_UP"}<=set(link[n]["flags"]) for n in ("r1","r2"))
        assert len(qdiscs)==2 and all("loss 100%" in q for q in qdiscs)
    else:
        assert "UP" not in link["r1"]["flags"]
        assert all("LOWER_UP" not in link[n]["flags"] for n in ("r1","r2"))
    assert next(e for e in events if e["event"]=="retiro")["errores"]==[]
    assert row["clock_domain"]=="mono_ns"
    assert Decimal(row["cadence_ms"])>=20 and Decimal(row["cadence_ms"])<=50
    assert abs(Decimal(row["loss_1s_pct"])-100*Decimal(row["loss_1s_n"])/
               Decimal(row["tx_1s_n"]))<Decimal("0.0000001")
    assert (Decimal(row["base_bfd_bps"])>0)==(row["scenario"]=="C")
    assert bool(row["detection_ms"]) and float(row["detection_ms"])>=float(row["detection_lo_ms"])
    if row["outcome"]=="recovered":
        assert (float(row["recovery_lo_ms"])<=float(row["recovery_ms"])<=float(row["recovery_hi_ms"]))
        assert (float(row["stable_ms"])>=float(row["recovery_ms"]))
    return meta


def extract_evidence(path,output):
    cooked=subprocess.run(["tshark","-n","-r",str(path/"control.pcapng"),"-Y","ospf.msg == 1 || bfd",
        "-T","fields","-E","header=y","-e","frame.number","-e","frame.time_epoch",
        "-e","frame.interface_name","-e","ip.src","-e","ip.dst","-e","ospf.hello.hello_interval",
        "-e","ospf.hello.router_dead_interval","-e","bfd.sta","-e","bfd.diag",
        "-e","udp.dstport"],capture_output=True,text=True,check=True,timeout=20)
    (output/"TShark_OSPF_BFD.tsv").write_text(cooked.stdout,encoding="utf8")
    evidence=path/"estado-durante.json"
    selected=load(evidence)
    summary="\n".join(f"{router}\n{selected[router]['show ip ospf route']}"
                      + selected[router].get("show bfd peers","") for router in ("r1","r4"))
    (output/"FRRouting_durante.txt").write_text(summary,encoding="utf8")


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--serie",default="v2")
    args=cli.parse_args()
    data=PROJECT/"Resultados"/STUDY/"definitiva"/args.serie
    output=PROJECT/"Logs"/"Auditoria_estudio"
    output.mkdir(parents=True,exist_ok=True)
    table=rows(data/"experimentos.csv")
    plan=load(PROJECT/"Datos"/STUDY/"definitiva"/args.serie/"plan.json")
    assert len(table)==len(plan)==60
    assert {entry["slot_id"] for entry in plan}=={row["slot_id"] for row in table}
    counts=Counter((r["failure"],r["scenario"]) for r in table)
    assert len(counts)==6 and all(v==10 for v in counts.values())
    captures=Counter()
    metadatos=[]
    for row in table:
        trial=PROJECT/row["source"]
        metadatos.append(verify_trial(trial,row))
        captures[(row["sondas_sha256"],row["control_sha256"])]+=1
    assert len(captures)==60 and max(captures.values())==1
    assert len({m["lab"] for m in metadatos})==60
    assert len({m["script_sha256"] for m in metadatos})==1
    assert len({m["sensor_sha256"] for m in metadatos})==1
    frozen=load(PROJECT/"Paper"/STUDY/"protocolo_fijado.json")
    for path,digest in frozen["sha256"].items():
        assert sha(PROJECT/path)==digest, path
    assert metadatos[0]["script_sha256"]==frozen["sha256"]["Scripts/estudio/campana.py"]
    assert metadatos[0]["sensor_sha256"]==frozen["sha256"]["Scripts/estudio/sensor.py"]
    for pair in rows(data/"contrastes.csv"):
        observed={(r["block"],r["scenario"]):Decimal(r["recovery_ms"])
                  for r in table if r["failure"]==pair["failure"] and r["recovery_ms"]}
        blocks={b for b,s in observed if s==pair["baseline"] and (b,pair["treatment"]) in observed}
        av=[observed[b,pair["baseline"]] for b in sorted(blocks)]
        bv=[observed[b,pair["treatment"]] for b in sorted(blocks)]
        effect=statistics.median(a-b for a,b in zip(av,bv))
        ma,mb=statistics.median(av),statistics.median(bv)
        assert abs(effect-Decimal(pair["median_paired_delta_ms"]))<Decimal("0.00001")
        assert abs((ma-mb)*100/ma-Decimal(pair["improvement_pct"]))<Decimal("0.00001")
    timer=[]; extremes=[]
    for failure in ("carrier","silent"):
        for scenario in ("A","B","C"):
            group=[r for r in table if r["failure"]==failure and r["scenario"]==scenario]
            xs=[float(r["recovery_ms"]) for r in group if r["recovery_ms"]]
            if len(xs)>=4:
                q1,_,q3=statistics.quantiles(xs,n=4,method="inclusive")
                lo,hi=q1-1.5*(q3-q1),q3+1.5*(q3-q1)
                extremes.extend(dict(slot_id=r["slot_id"],recovery_ms=r["recovery_ms"],
                                     lower_ms=lo,upper_ms=hi,status="retenido")
                                for r in group if r["recovery_ms"] and
                                not lo<=float(r["recovery_ms"])<=hi)
            if failure=="silent":
                for r in group:
                    nominal={"A":40000,"B":8000,"C":900}[scenario]
                    elapsed=r["bfd_age_r1_ms" if scenario=="C" else "hello_age_r1_ms"]
                    if elapsed and r["detection_node"]=="r1":
                        residual=max(0,nominal-float(elapsed))
                        observed=float(r["detection_ms"])
                        timer.append(dict(slot_id=r["slot_id"],nominal_ms=nominal,
                                          since_last_control_ms=elapsed,residual_ms=residual,
                                          observed_upper_ms=observed,difference_upper_ms=observed-residual))
    aux=(("temporizadores_r1.csv",timer,("slot_id","nominal_ms","since_last_control_ms",
           "residual_ms","observed_upper_ms","difference_upper_ms")),
         ("atipicos_retenidos.csv",extremes,("slot_id","recovery_ms","lower_ms","upper_ms","status")))
    for name,entries,fields in aux:
        with (output/name).open("w",encoding="utf8",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=fields)
            writer.writeheader()
            writer.writerows(entries)
    med=next(r for r in rows(data/"resumen.csv")
             if r["scenario"]=="C" and r["failure"]=="silent" and r["metric"]=="recovery_ms")
    representative=min((r for r in table if r["scenario"]=="C" and r["failure"]=="silent" and r["recovery_ms"]),
                       key=lambda row:abs(float(row["recovery_ms"])-float(med["median"])))
    extract_evidence(PROJECT/representative["source"],output)
    result=dict(trials=len(table),counts={f"{a}/{b}":n for (a,b),n in sorted(counts.items())},
                recovered=sum(r["outcome"]=="recovered" for r in table),
                discarded=[r for r in load(data/"intentos.json") if r["status"]!="complete" or "analysis_exclusion" in r],
                representative=representative["slot_id"],verified_sha256=len(captures)*2,
                model=json.loads((data/"modelo_grafo.json").read_text()),
                result_hashes={n:sha(data/n) for n in ("experimentos.csv","resumen.csv","contrastes.csv")})
    (output/"auditoria_numerica.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n",encoding="utf8")
    print(json.dumps(result,ensure_ascii=False,indent=2))


if __name__=="__main__":
    main()
