#!/usr/bin/env python3
"""CDRO A850 -> API institucional (simulación o inserción incremental).

Requiere los archivos ya probados:
- CDRO_GitHub_simulacion.py: conexión TLS con huella verificada al A850.
- CDRO_A850_extraer_CERCAP_v08.py: identificación de sensores y GETDATA.
- CDRO_A850_ingesta_CERCAP_v08.py: API privada con HMAC y anti-duplicados.

No modifica el gateway. Por defecto NUNCA escribe en MySQL.
"""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import os
import sys
from datetime import datetime, timedelta

from CDRO_GitHub_simulacion import PinnedA850Client, UTC, GUATEMALA, API_URL
from CDRO_A850_extraer_CERCAP_v08 import STATIONS, COLUMNS, get_sensors, fetch_sensor
from CDRO_A850_ingesta_CERCAP_v08 import STATIONS as INGEST_STATIONS, post_batch

STATION_SLUGS = ('trigales', 'la-hacienda', 'san-luis')
HIST_START = datetime(2025, 11, 14, 12, 0, tzinfo=GUATEMALA).astimezone(UTC)
HIST_END = datetime(2025, 11, 14, 18, 0, tzinfo=GUATEMALA).astimezone(UTC)


def get_interval(periodo: str, horas: int):
    if periodo == 'historico-2025':
        return HIST_START, HIST_END
    if not 1 <= horas <= 72:
        raise ValueError('La ventana de recuperación debe ser de 1 a 72 horas.')
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    return now - timedelta(hours=horas), now


def serializar_valor(value):
    """No redondea telemetría; rechaza valores que la API no admite."""
    try:
        decimal = Decimal(str(value))
        if not decimal.is_finite():
            raise ValueError('Número no finito')
        text = format(decimal, 'f')  # Evitar notación exponencial en la API.
        fraction = text.partition('.')[2]
        if len(fraction) > 8 or abs(decimal) >= Decimal('1e12'):
            raise ValueError('Valor con precisión fuera de rango permitido.')
        return text
    except (InvalidOperation, ValueError) as exc:
        raise RuntimeError(f'Valor meteorológico no admisible: {type(exc).__name__}') from exc


def obtener_filas(client, slug, start, end):
    sensors = get_sensors(client, STATIONS[slug]); data = {}
    for col in COLUMNS:
        # get_sensors comprueba el vínculo RTU/sensor y la unicidad en estas estaciones.
        sensor_id = sensors[col][0]
        slots, bad, pages = fetch_sensor(client, sensor_id, start, end, 120)
        print(f'  {col}: {len(slots)} válidas | {bad} omitidas | {pages} consulta(s)')
        data[col] = slots
    common = set.intersection(*(set(d) for d in data.values()))
    present = set.union(*(set(d) for d in data.values()))
    rows=[]; all_zero=0
    for dt in sorted(common):
        values = {col: serializar_valor(data[col][dt]) for col in COLUMNS}
        if all(Decimal(value) == 0 for value in values.values()):
            all_zero += 1
            continue
        rows.append({'timestamp': dt.astimezone(GUATEMALA).strftime('%Y-%m-%d %H:%M:%S'),
                     'values': values})
    print(f'  Registros completos: {len(rows)} | incompletos: {len(present - common)} | siete ceros descartados: {all_zero}')
    if len(rows) > 500:
        raise RuntimeError('Demasiados registros; limita la ventana para revisar antes de enviar.')
    return rows


def sincronizar(client, *, periodo, horas, modo):
    start, end = get_interval(periodo, horas)
    print(f'CDRO A850 {modo.upper()} | Periodo UTC: {start.isoformat()} .. {end.isoformat()} (fin exclusivo)')
    print('Panimachaj excluida: falta confirmar canal de precipitación 90/91.')
    totals = {'filas':0,'already_existing':0,'would_insert':0,'inserted':0}
    failed=[]
    secret = os.environ['CDRO_METEO_INGEST_SECRET']
    for slug in STATION_SLUGS:
        print(f'\nESTACIÓN {slug}')
        try:
            rows = obtener_filas(client, slug, start, end)
            code, rtu_id, _label = INGEST_STATIONS[slug]
            totals['filas'] += len(rows)
            for start_i in range(0, len(rows), 25):
                batch=rows[start_i:start_i+25]
                # Siempre validar con API antes de solicitar inserción.
                preview=post_batch(batch, secret, API_URL, 'dry_run', code, rtu_id, 35)
                if modo == 'commit' and periodo == 'historico-2025' and int(preview.get('would_insert', -1)) != 0:
                    raise RuntimeError('Se esperaban 0 nuevos en 2025; cancelado ANTES de insertar.')
                if modo == 'commit' and int(preview.get('would_insert', 0)) > 0:
                    result=post_batch(batch, secret, API_URL, 'commit', code, rtu_id, 35)
                else:
                    result=preview
                for field in ('already_existing','would_insert','inserted'):
                    totals[field] += int(result.get(field, 0))
                print(f"  Lote: {len(batch)} fechas | existentes={result.get('already_existing')} | "
                      f"nuevas={result.get('would_insert')} | insertadas={result.get('inserted')}")
        except Exception as exc:
            print(f'ERROR estación {slug}: {type(exc).__name__}: {exc}', file=sys.stderr)
            failed.append(slug)
    print('\nRESUMEN', totals)
    if modo == 'dry_run' and totals['inserted'] != 0:
        raise RuntimeError('La API informó inserciones durante la simulación: revisar.')
    if failed:
        raise RuntimeError('Fallaron estaciones: ' + ', '.join(failed))
    print('FINALIZADO:', 'Sin modificar MySQL' if modo == 'dry_run' else 'Ingesta autorizada; verificar estado en WordPress')
    return totals


def main():
    p=argparse.ArgumentParser(description='Sincronizador CDRO desde GitHub Actions')
    p.add_argument('--periodo', choices=('reciente', 'historico-2025'), default='reciente')
    p.add_argument('--horas', type=int, default=48, help='Ventana retrospectiva en horas, 1..72')
    p.add_argument('--modo', choices=('dry_run', 'commit'), default='dry_run')
    args=p.parse_args()
    missing=[v for v in ('CDRO_A850_USER','CDRO_A850_PASSWORD','CDRO_A850_CERT_SHA256',
                          'CDRO_METEO_INGEST_SECRET') if not os.environ.get(v)]
    if missing:
        raise RuntimeError('Faltan secretos: ' + ', '.join(missing))
    if len(os.environ['CDRO_METEO_INGEST_SECRET']) < 32:
        raise RuntimeError('La clave de ingesta no cumple el mínimo requerido.')
    client=PinnedA850Client(os.environ['CDRO_A850_USER'],
                           os.environ['CDRO_A850_PASSWORD'],
                           os.environ['CDRO_A850_CERT_SHA256'])
    sincronizar(client, periodo=args.periodo, horas=args.horas, modo=args.modo)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError) as exc:
        print('SINCRONIZACIÓN FALLIDA:', type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)
