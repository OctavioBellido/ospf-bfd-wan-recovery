#!/usr/bin/env bash
# Ejecución opcional de un solo ensayo del plan piloto en un laboratorio nuevo.
set -euo pipefail
cd "$(dirname "$0")"
serie="replica_$(date -u +%Y%m%dT%H%M%SZ)_$$"
if [[ $EUID != 0 || -e "Datos/Estudio_OSPF_BFD/piloto/$serie" ]]; then
  echo "Se requiere root en un host de laboratorio y una serie nueva." >&2
  exit 1
fi
echo "Serie independiente: $serie"
exec python3 -B Scripts/estudio/campana.py piloto --serie "$serie" --hasta 1
