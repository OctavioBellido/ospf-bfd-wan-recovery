from pathlib import Path
a=Path("Resultados/Estudio_OSPF_BFD/definitiva/v2")
b=Path("Logs/Mejoras/recalculo")
for name in ("experimentos.csv","resumen.csv","contrastes.csv","modelo_grafo.json"):
 assert (a/name).read_bytes()==(b/name).read_bytes()
 print(f"{name:20} idéntico")
