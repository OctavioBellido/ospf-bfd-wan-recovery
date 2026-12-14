"""Lectura de respuestas de vtysh archivadas en el ensayo original."""
from pathlib import Path
import json,re,sys
p=Path(__file__).resolve().parent/'Datos/Estudio_OSPF_BFD/definitiva/v2/definitiva-01-C-silent/intento-01/estado-antes.json'
r=json.loads(p.read_text())['r1']
print('R1 | definitiva-01-C-silent | antes')
if sys.argv[1]=='ospf':
    print('show ip ospf neighbor')
    print('ID       Estado  IP del vecino  IF')
    for s in r['show ip ospf neighbor'].splitlines():
        a=s.split()
        if a and a[0][0].isdigit():
            print(f'{a[0]:8} {a[2]:7} {a[5]:14} {a[6].split(":")[0]}')
    print('show ip ospf interface')
    for a in r['show ip ospf interface'].splitlines():
        if a.startswith(('eth1 is','eth2 is')): print(a)
        if 'Cost:' in a and 'Router ID' in a: print('  '+a.split(', ')[-1])
        if 'Timer intervals set' in a: print('  '+', '.join(a.split('set, ')[-1].split(', ')[:2]))
        if a.startswith('eth3 is'): break
else:
    print('show bfd peers')
    for s in r['show bfd peers'].splitlines():
        a=s.strip()
        if a.startswith('peer '):
            if 'eth1' not in a:break
            print(' '.join(a.split()[:2]+a.split()[-2:]))
        if a.startswith(('Status:','Local timers:','Remote timers:','Detect-multiplier:','Receive interval:','Transmission interval:','Detection timeout:')):
            print(('  ' if s.startswith('\t\t\t') else '')+a)

