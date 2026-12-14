# Recuperación de una WAN con OSPF y BFD

Este conjunto de datos permite medir cuánto tarda en volver la conectividad después de interrumpir un enlace de una WAN IPv4 redundante. Contiene los 60 despliegues definitivos de la serie v2, las trazas de tráfico, el programa de experimentación y los análisis posteriores.

![Topología del laboratorio en Containerlab](evidencias/Topologia.png)

La ruta principal une HA, R1, R2, R4 y HB. El camino de respaldo sustituye R2 por R3. Los costos OSPF al prefijo remoto son 21 y 51. El [mapa de interfaces](Laboratorio/Estudio_OSPF_BFD/README.md) detalla las redes de tránsito. La imagen es una visualización complementaria de la topología.

## Diseño y resultados

Cada uno de los diez bloques contiene los seis tratamientos en orden aleatorio. Se interrumpió R1–R2 por pérdida de portadora o por descarte bidireccional con el enlace activo. La recuperación se asigna a la primera respuesta de una serie de cinco sondas ICMP exitosas consecutivas posteriores a la inyección, con comprobación de la ruta alternativa. La cadencia programada fue de 25 ms. [Protocolo previo](Paper/Estudio_OSPF_BFD/Protocolo_experimental.md) y [huellas congeladas](Paper/Estudio_OSPF_BFD/protocolo_fijado.json).

| Escenario | OSPF Hello / Dead | BFD | Silenciosa, mediana (ms) | Portadora, mediana (ms) |
|---|---|---|---:|---:|
| A | 10 / 40 s | Desactivado | 34 524,508 | 39,833 |
| B | 2 / 8 s | Desactivado | 6 760,333 | 31,304 |
| C | 2 / 8 s | 300 ms × 3 | 767,877 | 33,441 |

[Mediciones individuales](Resultados/Estudio_OSPF_BFD/definitiva/v2/experimentos.csv) · [Resumen e IC bootstrap del 95 %](Resultados/Estudio_OSPF_BFD/definitiva/v2/resumen.csv) · [Diferencias emparejadas e IC originales](Resultados/Estudio_OSPF_BFD/definitiva/v2/contrastes.csv)

La comparación B frente a C mantiene los temporizadores OSPF. En falla silenciosa, la mediana de las diez diferencias B menos C fue de 5 956,666 ms y los diez bloques favorecieron a C. En pérdida de portadora fue de −3,6355 ms. El [Wilcoxon bilateral posterior](03_Wilcoxon/Informe.md) produjo valores p ajustados por Holm de 0,01171875 y 1 respectivamente. La familia incluye seis contrastes. El segundo resultado no establece equivalencia.

El [análisis temporal posterior](04_Jitter_BFD/Informe.md) conserva las 827 diferencias entre tramas de cada flujo. La media de los 823 intervalos positivos fue de 263,240 ms. El registro monotónico permitió identificar un salto del reloj que afectó cuatro diferencias. Las conclusiones se limitan a esta plataforma virtual y a los tipos de falla estudiados.

## Reproducción sin desplegar la red

Desde la raíz del repositorio en Linux, use Python 3.12, el módulo venv y TShark 4.2.2 disponible en PATH. El entorno de referencia fue Ubuntu 24.04.5 LTS sobre WSL2, con Python 3.12.3. Las dependencias de Python están fijadas en requirements.txt. No use Python con la opción -O, que desactiva comprobaciones.

~~~bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python verificar.py
python Scripts/estudio/auditar.py --serie v2
python Scripts/estudio/procesar.py definitiva --serie v2 --salida Logs/Mejoras/recalculo
python Scripts/estudio/comparar.py
python resumen.py
python 03_Wilcoxon/wilcoxon.py Resultados/Estudio_OSPF_BFD/definitiva/v2/experimentos.csv salida/wilcoxon
python 04_Jitter_BFD/jitter.py . salida/jitter
python estado.py ospf
python estado.py bfd
~~~

La auditoría comprueba las huellas de 120 capturas y las condiciones de los ensayos. El comparador verifica la igualdad binaria de cuatro resultados reconstruidos. Los análisis complementarios guardan CSV, informes y figuras en salida. Las copias de referencia están en 03_Wilcoxon y 04_Jitter_BFD. El directorio de piloto solo aporta la matriz exigida por las huellas del protocolo. Los cálculos publicados emplean exclusivamente la serie definitiva.

## Datos y evidencia

Cada subdirectorio de Datos/Estudio_OSPF_BFD/definitiva/v2 contiene el intento, su configuración efectiva, estados de FRRouting, relojes, eventos, sondas.pcap de HA y control.pcapng de R1. plan.json contiene la secuencia de ejecución. El campo source de la matriz enlaza cada fila con el directorio relativo del intento. Los archivos de configuración repetidos permiten verificar cada despliegue contra sus huellas. Git comparte el almacenamiento de contenidos idénticos.

En [evidencias](evidencias) se muestran recortes de la interfaz real de Wireshark y salidas de terminal. Para definitiva-01-C-silent/intento-01, abra control.pcapng con `ospf.msg == 1 && ip.src == 10.173.12.2` (trama 20) o `bfd && ip.src == 10.173.12.2` (99). En sondas.pcap filtre `icmp.seq in {217,218,219,246,247,248}` para ver ambos bordes de la interrupción. Los campos Respuesta y Solicitud indican la trama asociada. estado.py selecciona campos de las respuestas vtysh archivadas en estado-antes.json.

## Replicación experimental opcional

Solo para una máquina Linux de laboratorio aislada. Se requieren privilegios de administrador, Docker Engine nativo 29.10.2 con socket local, Containerlab 0.83.0, iproute2 con netem, util-linux, tcpdump, iputils, TShark y las imágenes con digest fijado en [diamante.clab.yml](Laboratorio/Estudio_OSPF_BFD/diamante.clab.yml). La campaña de referencia usó FRRouting 10.7.1_git y hosts Ubuntu 24.04. Las rutas de binarios y del socket corresponden a Ubuntu. Revise los permisos de Docker y la disponibilidad de las imágenes antes del despliegue.

`sudo bash desplegar.sh` crea una serie piloto nueva y ejecuta una sola casilla, incluida la falla y el retiro. El controlador campana.py configura los hosts a partir de hosts.json y usa los archivos de cada escenario. Para una campaña independiente use `sudo python3 Scripts/estudio/campana.py definitiva --serie replica01` con un nombre de serie sin uso. Nunca reutilice v2. El tratamiento de los datos archivados no requiere estas órdenes.

## Cita y procedencia

Consulte CITATION.cff y registre la revisión Git utilizada. La autoría se identifica colectivamente. El archivo SHA256SUMS permite validar los ficheros distribuidos. Los protocolos y datos se mantienen separados de los artículos científicos.
