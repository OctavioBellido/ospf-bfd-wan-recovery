"""Muestra la mediana del tiempo de recuperación y su IC bootstrap original."""
from pathlib import Path
import csv
p=Path(__file__).resolve().parent/'Resultados/Estudio_OSPF_BFD/definitiva/v2/resumen.csv'
print('Recuperación (ms) | n por escenario')
print('Falla   Esc  n   Mediana    IC 95 %')
for r in csv.DictReader(p.open()):
    if r['metric']=='recovery_ms':
        print(f"{r['failure']:7}  {r['scenario']}  {r['n']}  {float(r['median']):7.1f}  {float(r['ci_low']):.1f}–{float(r['ci_high']):.1f}")

