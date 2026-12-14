"""BFD Control en las trazas originales, sin combinar el tiempo de flujos distintos."""
from pathlib import Path
from decimal import Decimal
import json,hashlib,io,csv,struct,subprocess,argparse
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
FLOWS={'10.173.12.1':('eth1','10.173.12.2','R1-R2'),'10.173.12.2':('eth1','10.173.12.1','R2-R1'),
       '10.173.13.1':('eth2','10.173.13.2','R1-R3'),'10.173.13.2':('eth2','10.173.13.1','R3-R1')}
FIELDS='frame.number frame.interface_id frame.interface_name frame.time_epoch frame.len frame.cap_len ip.src ip.dst ip.id udp.dstport bfd.sta bfd.flags bfd.detect_time_multiplier bfd.my_discriminator bfd.your_discriminator bfd.desired_min_tx_interval bfd.required_min_rx_interval'.split()
def isb(raw):
    # Los originales son PCAPNG little-endian. ISB, opción 5 = isb_ifdrop.
    assert raw[8:12]==bytes.fromhex('4d3c2b1a')
    i=0; out={}; frames={}
    while i<len(raw):
        typ,n=struct.unpack_from('<II',raw,i)
        assert n>=12 and n==struct.unpack_from('<I',raw,i+n-4)[0]
        if typ==5:
            idx=struct.unpack_from('<I',raw,i+8)[0]
            j=i+20
            while j<i+n-4:
                tag,size=struct.unpack_from('<HH',raw,j)
                if tag==5:out[idx]=struct.unpack_from('<Q',raw,j+4)[0]
                j+=4+4*((size+3)//4)
        if typ==6:
            size=struct.unpack_from('<I',raw,i+20)[0]
            frames[len(frames)+1]=hashlib.sha256(raw[i+28:i+28+size]).hexdigest()
        i+=n
    return out,frames

def run(source,data,out):
    packets=[]; intervals=[]; audit=[]
    for row in data.itertuples():
        path=source/row.source
        file=path/'control.pcapng'
        raw=file.read_bytes()
        assert hashlib.sha256(raw).hexdigest()==row.control_sha256
        drop,hashes=isb(raw)
        args=['tshark','-n','-r',str(file),'-T','fields','-E','header=y','-Y','bfd && udp.dstport==3784']
        for f in FIELDS:args+=['-e',f]
        result=subprocess.run(args,text=True,capture_output=True,check=True)
        wire=list(csv.DictReader(io.StringIO(result.stdout),delimiter='\t'))
        if row.scenario!='C':
            assert not wire
            continue
        sensor=[json.loads(t) for t in (path/'control-mono.log').read_text().splitlines()]
        t0=int(row.t0_lo_ns)
        for ip,(iface,dest,flow) in FLOWS.items():
            w=[x for x in wire if x['ip.src']==ip and x['ip.dst']==dest and x['frame.interface_name']==iface]
            s=[x for x in sensor if x['kind']=='BFD' and x['interface']==iface and x['src']==ip and x['dst']==dest and t0-3000000000<=x['mono_ns']<t0]
            epoch=[int(Decimal(x['frame.time_epoch'])*10**9) for x in w]
            # Emparejar secuencias en orden de archivo. Buscar un tramo continuo por flujo.
            scores=[max(abs(epoch[k+j]-a['epoch_ns']) for j,a in enumerate(s)) for k in range(len(w)-len(s)+1)]
            k=int(np.argmin(scores))
            assert len(s)>1 and scores[k]<50000000 and sum(q<50000000 for q in scores)==1,(row.slot_id,ip,len(s),min(scores))
            idx=int(w[k]['frame.interface_id'])
            context=dict(ensayo=row.slot_id,bloque=row.block,falla=row.failure,interfaz=iface,flujo=flow,origen=ip,destino=dest)
            audit.append(dict(**context,pcapng_total_flujo=len(w),ventana_s=3,n_sensor=len(s),n_pcapng=len(s),
                discrepancia_max_ms=scores[k]/1e6,isb_ifdrop_interfaz=drop.get(idx),inicio_mono_ns=t0-3000000000,fin_exclusivo_ns=t0))
            for j,a in enumerate(s):
                x=w[k+j]
                num=int(x['frame.number'])
                assert int(x['frame.len'])==int(x['frame.cap_len'])==a['bytes']
                pkt=dict(**context,trama=num,epoch_ns=epoch[k+j],mono_ns=a['mono_ns'],bytes=int(x['frame.len']),
                         estado=int(x['bfd.sta'],0),flags=x['bfd.flags'],mult=int(x['bfd.detect_time_multiplier']),
                         tx_us=int(x['bfd.desired_min_tx_interval']),rx_us=int(x['bfd.required_min_rx_interval']),
                         local=x['bfd.my_discriminator'],remoto=x['bfd.your_discriminator'],sha256_trama=hashes[num])
                assert (pkt['estado'],pkt['mult'],pkt['tx_us'],pkt['rx_us'])==(3,3,300000,300000)
                if j:
                    prev=packets[-1]
                    pc=(pkt['epoch_ns']-prev['epoch_ns'])/1e6
                    mono=(pkt['mono_ns']-prev['mono_ns'])/1e6
                    intervals.append(dict(**context,desde=prev['trama'],hasta=num,pcap_ms=pc,mono_ms=mono,
                        desajuste_ms=pc-mono,fuera_pcap=not 225<=pc<=300,fuera_mono=not 225<=mono<=300,
                        alerta_reloj=abs(pc-mono)>10,duplicado_exacto=prev['sha256_trama']==pkt['sha256_trama'] and pc==0))
                packets.append(pkt)
        assert sum(1 for z in packets if z['ensayo']==row.slot_id)==row.base_bfd_packets
    pack=pd.DataFrame(packets); times=pd.DataFrame(intervals); quality=pd.DataFrame(audit)
    assert len(quality)==80
    for name,df in [('paquetes',pack),('intervalos',times),('control_calidad',quality)]:
        df.to_csv(out/(name+'.csv'),index=False)
    return pack,times,quality

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('raiz',type=Path)
    cli.add_argument('salida',type=Path)
    cli.add_argument('--reusar',action='store_true',help='Regenera figuras y tablas a partir de los CSV de extracción')
    args=cli.parse_args(); out=args.salida
    out.mkdir(exist_ok=True,parents=True)
    data=pd.read_csv(args.raiz/'Resultados/Estudio_OSPF_BFD/definitiva/v2/experimentos.csv')
    assert len(data)==data.slot_id.nunique()==60 and (data.scenario=='C').sum()==20
    if args.reusar:
        frames=[pd.read_csv(out/(n+'.csv')) for n in ['paquetes','intervalos','control_calidad']]
    else: frames=run(args.raiz,data,out)
    print('Paquetes BFD en ventana:',len(frames[0]))
    summarize(*frames,out)

def summarize(pack,t,q,out):
    assert (pack.bytes==66).all() and (pack['flags']=='0xc0').all()
    assert (t.mono_ms>0).all() and (q.isb_ifdrop_interfaz==0).all()
    assert (q.n_sensor==q.n_pcapng).all() and not pack.duplicated(['ensayo','flujo','epoch_ns','sha256_trama']).any()
    assert pack.groupby(['ensayo','flujo']).local.nunique().max()==1
    for _,g in pack.groupby('ensayo'):
        for x in g.itertuples():
            assert set(g[g.origen==x.destino].local)=={x.remoto}
    flows=list(pack.flujo.unique())
    rows=[]
    valid=t[t.pcap_ms>0]
    for name,tab,col in [('PCAPNG',valid,'pcap_ms'),('monotonico',t,'mono_ms'),('bruto',t,'pcap_ms')]:
        for f in flows+['Total']:
            p=pack if f=='Total' else pack[pack.flujo==f]
            v=tab if f=='Total' else tab[tab.flujo==f]
            seconds=q[q.flujo==(flows[0] if f=='Total' else f)].ventana_s.sum()
            x=v[col]
            a,b=x.quantile([.25,.75])
            rows.append(dict(serie=name,flujo=f,interfaz='ambas' if f=='Total' else p.interfaz.iloc[0],
                paquetes=len(p),intervalos=len(x),validos=int((x>0).sum()),media_ms=x.mean(),mediana_ms=x.median(),
                de_ms=x.std(ddof=1),min_ms=x.min(),max_ms=x.max(),**{'p%d_ms'%i:x.quantile(i/100) for i in (1,5,25,75,95,99)},
                bajo_225=int((x<225).sum()),sobre_300=int((x>300).sum()),atipicos=int((~x.between(a-1.5*(b-a),b+1.5*(b-a))).sum()),
                exposicion_s=seconds,tramas_s=len(p)/seconds,bytes=p.bytes.sum(),bits_s=p.bytes.sum()*8/seconds))
    stats=pd.DataFrame(rows)
    stats.to_csv(out/'estadistica.csv',index=False,float_format='%.9f')
    t[t.alerta_reloj|t.fuera_pcap|t.fuera_mono|t.duplicado_exacto].to_csv(out/'alertas.csv',index=False)
    m,n=rows[4],rows[9]
    models=[('Sin jitter',300.,4000/300),('Uniforme',262.5,4000/262.5),('Observado',m['media_ms'],m['tramas_s'])]
    pd.DataFrame([dict(modelo=k,intervalo_ms=x,tramas_s=y,bits_s=y*528) for k,x,y in models]).to_csv(out/'modelos.csv',index=False)
    print('Flujo      n   Media ms   DE ms')
    for z in rows[:5]:print('{flujo:7} {validos:4} {media_ms:10.3f} {de_ms:7.3f}'.format(**z))
    print('Deltas negativos:',len(t)-len(valid))
    plt.rcParams.update({'font.size':8.5,'pdf.fonttype':42,'axes.spines.top':False,'axes.spines.right':False,
                         'axes.edgecolor':'#687689','text.color':'#142b42','axes.labelcolor':'#142b42'})
    def finish(fig,key):
        fig.savefig(out/(key+'.pdf'),metadata={'CreationDate':None})
        fig.savefig(out/(key+'.png'),dpi=600)
        plt.close(fig)
    def plot():
        fig,ax=plt.subplots(figsize=(3.35,2.45),layout='constrained')
        ax.grid(axis='y',color='#dce4ed',linewidth=.6)
        ax.set_axisbelow(True)
        return fig,ax
    fig,ax=plot()
    ax.hist(valid.pcap_ms,bins=np.arange(220,316,5),color='#17627c',edgecolor='white',lw=.6)
    for k in (225,300):ax.axvline(k,ls='--',lw=1,color='#bf5019')
    ax.set(xlabel='Intervalo entre tramas (ms)',ylabel='Número de intervalos',xticks=[225,240,255,270,285,300])
    ax.set_title(f"PCAPNG  ·  {len(valid)} intervalos positivos",loc='left',fontsize=9,weight='bold')
    finish(fig,'histograma')
    fig,ax=plot()
    ax.boxplot([valid[valid.flujo==f].pcap_ms for f in flows],tick_labels=[s.replace('-','→') for s in flows],
        patch_artist=True,boxprops=dict(facecolor='#c6e3e8',edgecolor='#17627c'),medianprops=dict(color='#ac4112',lw=1.7))
    ax.set(ylabel='Intervalo (ms)',yticks=[225,240,255,270,285,300],ylim=(218,313))
    ax.set_title('Flujos observados en R1',loc='left',fontsize=9,weight='bold')
    finish(fig,'cajas')
    fig,ax=plot()
    bars=ax.bar([k for k,x,y in models],[y*528/1000 for k,x,y in models],color=['#9baebe','#386488','#007769'],width=.62)
    ax.set(ylim=(0,9.6),ylabel='Tráfico BFD (kbit/s)')
    ax.bar_label(bars,fmt='%.3f',padding=3)
    ax.set_title('Cuatro flujos  ·  66 bytes por trama',loc='left',fontsize=9,weight='bold')
    finish(fig,'modelos')
    table='\n'.join('| {flujo} | {paquetes} | {validos} | {media_ms:.3f} | {mediana_ms:.3f} | {de_ms:.3f} | {tramas_s:.3f} | {bits_s:.1f} |'.format(**z) for z in rows[:5])
    report=f"""# BFD Control en la ventana anterior a la falla

Se verificó por SHA-256 cada control.pcapng de los 60 ensayos definitivos. TShark filtró bfd && udp.dstport==3784. Los 40 ensayos A y B no mostraron ese tráfico. En los 20 C se usó [t0_lo_ns − 3 s, t0_lo_ns) del sensor monotónico de R1. Se localizaron las tramas en orden de archivo mediante coincidencia única por interfaz, origen, destino y secuencia de tiempos de época con tolerancia de 50 ms. Discrepancia máxima de asociación de {q.discrepancia_max_ms.max():.3f} ms. Los límites y conteos se conservan en control_calidad.csv.

Se separaron R1↔R2 por eth1 y R1↔R3 por eth2, cada sentido por separado. Las 80 series estables muestran estado Up, sin Poll ni Final, discriminadores recíprocos y multiplicador 3. En ambas direcciones, máximo entre TX mínimo deseado y RX mínimo exigido por el par de 300 ms. Tiempo nominal de detección de 900 ms. Se observan salidas y llegadas en R1. Las llegadas incluyen el transporte hasta el observador.

## Duraciones positivas en PCAPNG

| Sentido | Tramas | n | Media ms | Mediana ms | DE ms | tramas/s | bit/s |
|---|---:|---:|---:|---:|---:|---:|---:|
{table}

Las diferencias solo unen tramas consecutivas del mismo ensayo y sentido. Se consolidan las duraciones, ponderadas por su número. estadistica.csv incluye extremos, desviación muestral, percentiles lineales y recuento de atípicos por cercas de Tukey (1,5 RIC). bruto conserva las restas del reloj civil incluso cuando carecen de interpretación física. Los gráficos temporales usan únicamente diferencias positivas.

## Calidad del tiempo y sensibilidad

De {len(t)} diferencias, {len(t)-len(valid)} son negativas en definitiva-09-C-carrier. El desfase simultáneo cercano a −1013 ms en los cuatro sentidos es compatible con un salto del reloj civil. No se ordenaron las tramas por fecha ni se reemplazaron sus marcas. El sensor monotónico independiente para las mismas {len(t)} diferencias da media {n['media_ms']:.3f} ms, mediana {n['mediana_ms']:.3f} ms y rango {n['min_ms']:.3f}–{n['max_ms']:.3f} ms. En {int(t.alerta_reloj.sum())} pares la discrepancia supera 10 ms, umbral diagnóstico sin efecto de exclusión. alertas.csv incluye también las desviaciones de banda de ambos relojes.

En PCAPNG hay {m['bajo_225']} duraciones positivas por debajo de 225 ms y {m['sobre_300']} sobre 300 ms, con extremos de {m['min_ms']:.3f} y {m['max_ms']:.3f} ms. En el sensor hay {int(t.fuera_mono.sum())} fuera de banda. Se mantienen las desviaciones. Pueden intervenir la planificación de procesos, el transporte y las marcas de captura. No es posible atribuir cada desviación a una causa. No se detectaron tramas idénticas con igual tiempo dentro del flujo, truncamientos ni descartes declarados por la interfaz (ISB ifdrop). La concordancia con el sensor y los conteos de la campaña no excluye pérdidas comunes. BFD Control sin autenticación carece aquí de número de secuencia.

## Comparación con los modelos

La [sección 6.8.7 del RFC 5880](https://www.rfc-editor.org/rfc/rfc5880#section-6.8.7) especifica una reducción aleatoria de 0 a 25 % para este multiplicador. Para 300 ms corresponde a 225–300 ms. Suponer una reducción uniforme e independiente da reducción media de 12,5 % e intervalo esperado de 262,5 ms. La distribución uniforme es una hipótesis de cálculo. Sin jitter se esperan 300 ms. La media observada difiere en {m['media_ms']-262.5:+.3f} ms del modelo uniforme y en {m['media_ms']-300:+.3f} ms del nominal.

Se divide el conteo por 20 × 3 = 60 s simultáneos. Se suman frame.len × 8, con cabeceras Ethernet, IP, UDP y BFD, sin añadir FCS, preámbulo ni separación entre tramas. Las {len(pack)} tramas de 66 bytes dan {m['bits_s']:.1f} bit/s. Cuatro flujos con tasa de largo plazo 1000 / E[intervalo en ms] por sentido dan 7040 bit/s sin jitter y 8045,71 bit/s bajo uniformidad. Las ventanas breves y sus bordes pueden sesgar las duraciones completas. Las tasas se estiman por conteo directo. El resultado es descriptivo y no demuestra uniformidad ni cumplimiento exacto del RFC.
"""
    (out/'Informe.md').write_text(report,encoding='utf8')

if __name__=='__main__':
    main()
