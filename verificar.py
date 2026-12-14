"""Comprobación SHA-256 de los insumos de investigación y resultados archivados."""
from pathlib import Path
import hashlib,sys
root=Path(__file__).resolve().parent
n=0
for line in (root/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
    digest,name=line.split('  ',1)
    file=root/name
    if not file.is_file() or hashlib.sha256(file.read_bytes()).hexdigest()!=digest:
        sys.exit(f'Falta el archivo o cambió su contenido: {name}')
    n+=1
print(f'Integridad correcta en {n} archivos.')

