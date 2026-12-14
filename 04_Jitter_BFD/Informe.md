# BFD Control en la ventana anterior a la falla

Se verificó por SHA-256 cada control.pcapng de los 60 ensayos definitivos. TShark filtró bfd && udp.dstport==3784. Los 40 ensayos A y B no mostraron ese tráfico. En los 20 C se usó [t0_lo_ns − 3 s, t0_lo_ns) del sensor monotónico de R1. Se localizaron las tramas en orden de archivo mediante coincidencia única por interfaz, origen, destino y secuencia de tiempos de época con tolerancia de 50 ms. Discrepancia máxima de asociación de 12.162 ms. Los límites y conteos se conservan en control_calidad.csv.

Se separaron R1↔R2 por eth1 y R1↔R3 por eth2, cada sentido por separado. Las 80 series estables muestran estado Up, sin Poll ni Final, discriminadores recíprocos y multiplicador 3. En ambas direcciones, máximo entre TX mínimo deseado y RX mínimo exigido por el par de 300 ms. Tiempo nominal de detección de 900 ms. Se observan salidas y llegadas en R1. Las llegadas incluyen el transporte hasta el observador.

## Duraciones positivas en PCAPNG

| Sentido | Tramas | n | Media ms | Mediana ms | DE ms | tramas/s | bit/s |
|---|---:|---:|---:|---:|---:|---:|---:|
| R1-R2 | 229 | 208 | 261.524 | 260.248 | 22.615 | 3.817 | 2015.2 |
| R2-R1 | 226 | 205 | 265.076 | 267.667 | 23.359 | 3.767 | 1988.8 |
| R1-R3 | 229 | 208 | 264.454 | 265.485 | 22.640 | 3.817 | 2015.2 |
| R3-R1 | 223 | 202 | 261.893 | 261.565 | 23.089 | 3.717 | 1962.4 |
| Total | 907 | 823 | 263.240 | 262.510 | 22.936 | 15.117 | 7981.6 |

Las diferencias solo unen tramas consecutivas del mismo ensayo y sentido. Se consolidan las duraciones, ponderadas por su número. estadistica.csv incluye extremos, desviación muestral, percentiles lineales y recuento de atípicos por cercas de Tukey (1,5 RIC). bruto conserva las restas del reloj civil incluso cuando carecen de interpretación física. Los gráficos temporales usan únicamente diferencias positivas.

## Calidad del tiempo y sensibilidad

De 827 diferencias, 4 son negativas en definitiva-09-C-carrier. El desfase simultáneo cercano a −1013 ms en los cuatro sentidos es compatible con un salto del reloj civil. No se ordenaron las tramas por fecha ni se reemplazaron sus marcas. El sensor monotónico independiente para las mismas 827 diferencias da media 263.391 ms, mediana 262.680 ms y rango 224.613–306.226 ms. En 5 pares la discrepancia supera 10 ms, umbral diagnóstico sin efecto de exclusión. alertas.csv incluye también las desviaciones de banda de ambos relojes.

En PCAPNG hay 0 duraciones positivas por debajo de 225 ms y 37 sobre 300 ms, con extremos de 225.168 y 305.825 ms. En el sensor hay 41 fuera de banda. Se mantienen las desviaciones. Pueden intervenir la planificación de procesos, el transporte y las marcas de captura. No es posible atribuir cada desviación a una causa. No se detectaron tramas idénticas con igual tiempo dentro del flujo, truncamientos ni descartes declarados por la interfaz (ISB ifdrop). La concordancia con el sensor y los conteos de la campaña no excluye pérdidas comunes. BFD Control sin autenticación carece aquí de número de secuencia.

## Comparación con los modelos

La [sección 6.8.7 del RFC 5880](https://www.rfc-editor.org/rfc/rfc5880#section-6.8.7) especifica una reducción aleatoria de 0 a 25 % para este multiplicador. Para 300 ms corresponde a 225–300 ms. Suponer una reducción uniforme e independiente da reducción media de 12,5 % e intervalo esperado de 262,5 ms. La distribución uniforme es una hipótesis de cálculo. Sin jitter se esperan 300 ms. La media observada difiere en +0.740 ms del modelo uniforme y en -36.760 ms del nominal.

Se divide el conteo por 20 × 3 = 60 s simultáneos. Se suman frame.len × 8, con cabeceras Ethernet, IP, UDP y BFD, sin añadir FCS, preámbulo ni separación entre tramas. Las 907 tramas de 66 bytes dan 7981.6 bit/s. Cuatro flujos con tasa de largo plazo 1000 / E[intervalo en ms] por sentido dan 7040 bit/s sin jitter y 8045,71 bit/s bajo uniformidad. Las ventanas breves y sus bordes pueden sesgar las duraciones completas. Las tasas se estiman por conteo directo. El resultado es descriptivo y no demuestra uniformidad ni cumplimiento exacto del RFC.
