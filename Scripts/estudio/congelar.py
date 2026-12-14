#!/usr/bin/env python3
"""Valida doce pilotos y fija el protocolo antes de iniciar la serie definitiva."""
import csv
from datetime import datetime,timezone
import hashlib
import json
from pathlib import Path

from campana import PROJECT, LAB

raw=PROJECT/"Datos"/"Estudio_OSPF_BFD"/"piloto"/"v2"
processed=PROJECT/"Resultados"/"Estudio_OSPF_BFD"/"piloto"/"v2"/"experimentos.csv"
paper=PROJECT/"Paper"/"Estudio_OSPF_BFD"
with processed.open(newline="") as file:
    pilot=list(csv.DictReader(file))
plan=json.loads((raw/"plan.json").read_text())
assert len(pilot)==len(plan)==12
assert {r["slot_id"] for r in pilot}=={r["slot_id"] for r in plan}
assert all(r["script_sha256"] and r["sondas_sha256"] for r in pilot)
for row in pilot:
    assert row["clock_domain"]=="mono_ns"
    assert row["outcome"]=="recovered" and float(row["baseline_rx"])/float(row["baseline_tx"])>=.97
    assert 20 <= float(row["cadence_ms"])<=50
    assert float(row["fault_width_ms"])<100
    assert row["fib_hi_ms"] and row["rib_hi_ms"],row["slot_id"]
    assert float(row["base_bfd_pps"])>0 if row["scenario"]=="C" else float(row["base_bfd_pps"])==0
    assert row["detection_ms"], row["slot_id"]
paths=[*Path(__file__).resolve().parent.glob("*.py"),paper/"Protocolo_experimental.md",processed,
       *[path for path in LAB.rglob("*") if path.is_file()]]
data={str(path.relative_to(PROJECT)):hashlib.sha256(path.read_bytes()).hexdigest()
      for path in sorted(paths) if path.name in ("campana.py","sensor.py","procesar.py","congelar.py",
      "Protocolo_experimental.md","experimentos.csv") or LAB in path.parents}
file=paper/"protocolo_fijado.json"
with file.open("x",encoding="utf8") as output:
    json.dump({"timestamp":datetime.now(timezone.utc).isoformat(),"valid_pilots":len(pilot),
               "pilot_slots":[r["slot_id"] for r in pilot],"sha256":data},output,indent=2)
    output.write("\n")
print("Protocolo fijado: 12 pilotos válidos, sin incluirlos en la serie definitiva.")
