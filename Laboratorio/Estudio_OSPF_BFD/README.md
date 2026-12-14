# Topología redundante

| Enlace | Extremo 1 | Extremo 2 | Prefijo | Costos de salida |
|---|---|---|---|---|
| Acceso A | HA eth1 10.173.101.2 | R1 eth3 10.173.101.1 | 10.173.101.0/24 | R1 1, OSPF pasivo |
| Principal 1 | R1 eth1 10.173.12.1 | R2 eth1 10.173.12.2 | 10.173.12.0/30 | 10 / 10 |
| Principal 2 | R2 eth2 10.173.24.1 | R4 eth1 10.173.24.2 | 10.173.24.0/30 | 10 / 10 |
| Alternativo 1 | R1 eth2 10.173.13.1 | R3 eth1 10.173.13.2 | 10.173.13.0/30 | 25 / 25 |
| Alternativo 2 | R3 eth2 10.173.34.1 | R4 eth2 10.173.34.2 | 10.173.34.0/30 | 25 / 25 |
| Acceso B | R4 eth3 10.173.104.1 | HB eth1 10.173.104.2 | 10.173.104.0/24 | R4 1, OSPF pasivo |

Área OSPF 0. En ambos sentidos la ruta principal tiene costo total 21 hasta la red de destino, y la alternativa, 51. HA y HB usan la puerta de enlace del router adyacente. Cada nodo usa network-mode none y enlaces veth de Containerlab. Las direcciones residen solo en dichos namespaces. El YAML fija el digest de las imágenes.

Los archivos de cada tratamiento se copian a ext4 para los bind mounts. El controlador conserva copia de los archivos, registra las evidencias en D y retira su despliegue cuando concluye el intento. Los parámetros administrativos del ensayo se encuentran en el protocolo de investigación.
