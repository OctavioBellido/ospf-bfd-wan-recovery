"""Contraste posterior a la campaña por bloques completos. Python >=3.10, SciPy."""
import csv, itertools, argparse, hashlib
from pathlib import Path
from decimal import Decimal
from statistics import median
from scipy.stats import rankdata, binomtest, wilcoxon

def save(file, rows):
    with file.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=rows[0])
        w.writeheader()
        w.writerows(rows)

def holm(rows,key):
    previous=0.
    for k,r in enumerate(sorted(rows,key=lambda r:r[key])):
        previous=max(previous,min(1.,(len(rows)-k)*r[key]))
        r[key+"_holm6"]=previous

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("matriz",type=Path)
    cli.add_argument("salida",type=Path)
    args=cli.parse_args()
    out=args.salida
    out.mkdir(exist_ok=True,parents=True)
    data=list(csv.DictReader(args.matriz.open(encoding="utf-8")))
    grid={(r['failure'],int(r['block']),r['scenario']):r for r in data}
    assert len(data)==len(grid)==len({r['slot_id'] for r in data})==60
    assert all(r['outcome']=='recovered' and r['recovery_ms'] for r in data)
    pairs=[]; stats=[]
    for failure in ('silent','carrier'):
        for a,b in ('AB','BC','AC'):
            raw=[]
            for block in range(1,11):
                x,y=[grid[failure,block,s] for s in (a,b)]
                v,u=[Decimal(z['recovery_ms'])*1000 for z in (x,y)]
                assert v==int(v) and u==int(u)
                raw.append(dict(falla=failure,par=a+'-'+b,bloque=block,id_x=x['slot_id'],id_y=y['slot_id'],
                                x_ms=x['recovery_ms'],y_ms=y['recovery_ms'],dif_us=int(v-u),dif_ms=float((v-u)/1000)))
            nz=[r for r in raw if r['dif_us']]
            d=[r['dif_us'] for r in nz]
            ranks=rankdata(list(map(abs,d)),method='average')
            for row,rank in zip(nz,ranks): row['rango']=float(rank)
            for row in raw:row.setdefault('rango','')
            pairs.extend(raw)
            pos=sum(float(rank) for rank,t in zip(ranks,d) if t>0)
            total=float(sum(ranks))
            w=min(pos,total-pos)
            # Distribución condicional exacta. Los rangos medios son múltiplos de 1/2.
            n=len(d)
            values=[sum(j for i,j in zip(signs,ranks) if i) for signs in itertools.product((0,1),repeat=n)]
            p=sum(min(v,total-v)<=w for v in values)/len(values)
            ties=n-len(set(map(abs,d)))
            if not ties and n:
                check=wilcoxon(d,zero_method='wilcox',alternative='two-sided',method='exact')
                assert (w,p)==(check.statistic,check.pvalue)
            k=sum(z>0 for z in d)
            ps=binomtest(k,n,0.5,alternative='two-sided').pvalue if n else 1.
            stats.append(dict(falla=failure,par=a+'-'+b,n_pares=len(raw),n_efectivo=n,ceros=len(raw)-n,
                repeticiones_abs=ties,positivos=k,negativos=n-k,mediana_dif_ms=median(r['dif_us'] for r in raw)/1000,
                W_pos=pos,W_neg=total-pos,W=w,asignaciones=2**n,p=p,p_signos=ps))
    holm(stats,'p')
    holm(stats,'p_signos')
    save(out/'pares.csv',pairs)
    save(out/'contrastes.csv',stats)
    doc=['# Recuperación por bloques · análisis inferencial posterior',
         '', 'Análisis exploratorio añadido después de la campaña, sin cambios al protocolo ni a los intervalos bootstrap originales. Variable recovery_ms, con diferencias X menos Y. Un valor positivo favorece a Y. El contraste de mayor interés es B–C, que mantiene OSPF en 2/8 s y añade BFD.','',
         '| Falla | X–Y | Pares | Δ mediano (ms) | + / − | W | p bilateral | Holm | p signos | Holm signos |',
         '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    print('Falla    Par    W       p    Holm')
    for r in stats:
        print('{falla:8} {par} {W:4.1f} {p:7.5f} {p_holm6:7.5f}'.format(**r))
        doc.append('| {falla} | {par} | {n_efectivo} | {mediana_dif_ms:.4f} | {positivos} / {negativos} | {W:g} | {p:.8f} | {p_holm6:.8f} | {p_signos:.8f} | {p_signos_holm6:.8f} |'.format(**r))
    doc+=['','## Método y lectura','',
      'Se emparejó por bloque dentro de cada falla. silent indica descarte sin pérdida de portadora y carrier indica pérdida de portadora. Se usó la precisión publicada del CSV en microsegundos enteros. Wilcoxon descarta diferencias exactamente nulas y asigna el rango medio a valores absolutos empatados. En estos datos hubo %d ceros y %d repeticiones de magnitudes. W es el menor de los dos rangos sumados por signo.'%(sum(x['ceros'] for x in stats),sum(x['repeticiones_abs'] for x in stats)),
      '', 'El valor p bilateral es la proporción de las 2ⁿ inversiones de signo con W menor o igual al observado. Se verificó con SciPy cuando no hubo empates. La prueba de signos usa una binomial bilateral exacta de parámetro 0,5 sobre las diferencias no nulas. Para cada método se aplicó Holm por separado a una familia de seis contrastes, que incluye ambos tipos de falla. La familia de signos es una comprobación de sensibilidad. Se usa 0,05 como umbral exploratorio.',
      '', 'Se supone independencia entre bloques y simetría de las diferencias bajo la hipótesis nula de Wilcoxon. Signos evita el supuesto de simetría, a costa de descartar magnitudes. Los tratamientos comparten una sola máquina. Diez bloques no permiten evaluar bien la simetría ni extrapolar a otras plataformas. La resolución de las sondas de 25 ms limita la interpretación de diferencias pequeñas. Un resultado sin significación no establece equivalencia.',
      '', 'Con falla silenciosa, los diez bloques favorecen a C frente a B. Los tres contrastes silenciosos conservan evidencia tras Holm. En carrier ningún contraste supera el umbral ajustado. Los intervalos bootstrap originales son puntuales, sin ajuste simultáneo, y se conservan en el directorio de resultados del estudio.',
      '', 'Matriz SHA-256 ' + hashlib.sha256(args.matriz.read_bytes()).hexdigest(),
      '', '[Wilcoxon en SciPy](https://docs.scipy.org/doc/scipy/reference/generated/scipy.stats.wilcoxon.html) · [Holm](https://www.statsmodels.org/stable/generated/statsmodels.stats.multitest.multipletests.html)']
    (out/'Informe.md').write_text('\n'.join(doc)+'\n',encoding='utf8')
if __name__=='__main__': main()
