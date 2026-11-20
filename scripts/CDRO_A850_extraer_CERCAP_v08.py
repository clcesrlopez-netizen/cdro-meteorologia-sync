#!/usr/bin/env python3
"""ADCON A850 CERCAP: consulta histórica de RTU con addXPI (solo lectura).

Extracción CSV de siete variables para La Hacienda, San Luis y Trigales.
Panimachaj se diagnostica, pero NO se exporta para ingesta porque tiene
DOS sensores Precipitation; su significado debe validarse institucionalmente.
No almacena contraseñas, no escribe en A850 ni en WordPress/MySQL.
"""
from __future__ import annotations

import argparse
import base64
import csv
import getpass
import hashlib
import json
import gzip
import math
from pathlib import Path
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

ENDPOINT = 'https://192.168.5.251/cgi-bin/addXPI'
GATEWAY_ID = '450208'
GUATEMALA = timezone(timedelta(hours=-6))
UTC = timezone.utc
COLUMNS = ('Global Radiation', 'Wind Speed', 'Precipitation', 'Wind Direction',
           'Temperature', 'Relative Humidity', 'Leaf Wetness')
STATIONS = {
    'trigales': {'node_id': 28, 'name': 'Aldea los Trigales', 'slug': 'Trigales'},
    'la-hacienda': {'node_id': 6, 'name': 'La Hacienda', 'slug': 'La_Hacienda'},
    'san-luis': {'node_id': 24, 'name': 'Aldea San Luis', 'slug': 'San_Luis'},
    'panimachaj': {'node_id': 27, 'name': 'Aldea Panimachaj', 'slug': 'Panimachaj'},
}
MAX_PAGES_PER_SENSOR = 10
MAX_SLOTS = 150
MIN_DELAY_S = 0.4
MAX_RESPONSE_BYTES = 5_000_000


def elements_named(root, name):
    return [x for x in root.iter() if x.tag.rsplit('}', 1)[-1] == name]


def xml_request(command, **fields):
    root = ET.Element('requests')
    ET.SubElement(root, 'requests_info', version='3.7', host_id=GATEWAY_ID)
    req = ET.SubElement(root, 'request')
    ET.SubElement(req, 'request_info', id='1', command=command, **fields)
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


class Client:
    def __init__(self, user, password, cafile=None, diagnostic_insecure=False):
        if diagnostic_insecure:
            print('AVISO: validación TLS desactivada SOLO para diagnóstico dentro de VPN.', file=sys.stderr)
            context = ssl._create_unverified_context()
        else:
            context = ssl.create_default_context(cafile=cafile)
        self.context = context
        token = base64.b64encode(f'{user}:{password}'.encode('utf-8')).decode('ascii')
        self.authorization = 'Basic ' + token
        self.calls = 0

    def call(self, command, **attrs):
        if self.calls:
            time.sleep(MIN_DELAY_S)
        self.calls += 1
        req = urllib.request.Request(ENDPOINT, data=xml_request(command, **attrs),
                 headers={'Authorization': self.authorization,
                          'Content-Type': 'application/xml',
                          'Accept': 'application/xml', 'Accept-Encoding': 'gzip'},
                 method='POST')
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=35) as response:
                if response.status != 200:
                    raise RuntimeError(f'HTTP {response.status}')
                body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise RuntimeError('Respuesta XML demasiado grande.')
                if response.headers.get('Content-Encoding', '').lower() == 'gzip':
                    body = gzip.decompress(body)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f'HTTP {exc.code} en {command}; verifica credenciales y permisos.') from None
        except urllib.error.URLError as exc:
            raise RuntimeError(f'Error de conexión A850: {exc.reason}') from None
        if len(body) > MAX_RESPONSE_BYTES or b'<!DOCTYPE' in body.upper() or b'<!ENTITY' in body.upper():
            raise RuntimeError('Respuesta XML demasiado grande o con entidades no permitidas.')
        try:
            root = ET.fromstring(body)
        except ET.ParseError as exc:
            raise RuntimeError(f'XML incorrecto: {exc}') from None
        for response_info in elements_named(root, 'response_info'):
            result = response_info.get('result', '')
            if result and result.lower() not in ('ok', 'success'):
                raise RuntimeError(f'El A850 devolvió {command}={result}.')
        return root


def get_sensors(client, station):
    config = client.call('select')
    rtus = [r for r in elements_named(config, 'rtu')
            if r.get('node_id') == str(station['node_id'])]
    if len(rtus) != 1:
        raise RuntimeError('No se encontró exactamente una RTU con el ID esperado. Sin extracción.')
    rtu = rtus[0]
    if rtu.get('name', '').casefold() != station['name'].casefold():
        raise RuntimeError(f"Nombre de RTU inesperado: {rtu.get('name')}; detén para revisar mapeo.")
    idx = rtu.get('_index')
    if not idx:
        raise RuntimeError('La RTU no tiene _index.')
    found = {}
    for sensor in elements_named(config, 'sensor'):
        if sensor.get('_rtu_index') != idx:
            continue
        name, sid = sensor.get('name', ''), sensor.get('node_id', '')
        if name in COLUMNS and sid.isdecimal():
            found.setdefault(name, []).append(sid)
    missing = sorted(set(COLUMNS) - set(found))
    if missing:
        raise RuntimeError('Faltan variables: ' + ', '.join(missing))
    print(f"RTU: {rtu.get('name')} | node_id={rtu.get('node_id')} | _index={idx}")
    for col in COLUMNS:
        print(f"  {col}: sensor_id={','.join(found[col])}")
    for col in COLUMNS:
        if len(found[col]) != 1 and (station['node_id'] != 27 or col != 'Precipitation'):
            raise RuntimeError(f'Sensores duplicados inesperados: {col}; revisión manual necesaria.')
    return found


def fetch_sensor(client, sensor_id, start, end, max_slots):
    cursor = start - timedelta(seconds=1)  # GETDATA responde después del instante solicitado
    records = {}
    bad_states = 0
    pages = 0
    while pages < MAX_PAGES_PER_SENSOR:
        pages += 1
        doc = client.call('getdata', node_id=str(sensor_id),
                          timestamp=cursor.strftime('%Y-%m-%dT%H:%M:%SZ'),
                          max_slots=str(max_slots))
        slots = elements_named(doc, 'slot')
        if not slots:
            break
        last = cursor
        for slot in slots:
            try:
                stamp = datetime.fromisoformat(slot.get('timestamp', '').replace('Z', '+00:00')).astimezone(UTC)
            except (ValueError, TypeError):
                continue
            if stamp > last:
                last = stamp
            if not start <= stamp < end:
                continue
            if slot.get('state', '') != 'valid':
                bad_states += 1
                continue
            value = slot.get('value', '').strip()
            try:
                number = float(value)
            except ValueError:
                bad_states += 1
                continue
            if not math.isfinite(number):
                bad_states += 1
                continue
            if stamp in records and records[stamp] != value:
                raise RuntimeError(f'Valores conflictivos del sensor {sensor_id} en {stamp}')
            records[stamp] = value
        if last <= cursor:
            raise RuntimeError(f'Sensor {sensor_id}: GETDATA no avanzó; consulta detenida.')
        cursor = last
        if cursor >= end:
            break
    if pages == MAX_PAGES_PER_SENSOR and cursor < end:
        raise RuntimeError('Se alcanzó el límite de páginas; reduce el período.')
    return records, bad_states, pages


def write_csv(out, all_data):
    times = [set(d) for d in all_data.values()]
    common = set.intersection(*times)
    all_times = set.union(*times)
    if not common:
        print('SIN FILAS COMPLETAS en el intervalo: no se generó CSV. Prueba otro período histórico.')
        return 0
    if out.exists():
        raise RuntimeError(f'El archivo {out} ya existe. Selecciona otro nombre para no sobrescribir.')
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('w', encoding='utf-8', newline='') as handle:
        wr = csv.writer(handle)
        wr.writerow(['Timestamp', *COLUMNS])
        for stamp in sorted(common):
            local = stamp.astimezone(GUATEMALA).strftime('%Y-%m-%d %H:%M:%S')
            wr.writerow([local, *(all_data[c][stamp] for c in COLUMNS)])
    print(f'CSV guardado: {out.resolve()}')
    print(f'Filas completas: {len(common)} | instantes incompletos omitidos: {len(all_times-common)}')
    if all_times-common:
        print('AVISO: las filas incompletas NO se rellenan con ceros.')
    return len(common)


def main():
    p = argparse.ArgumentParser(description='CERCAP A850: extrae históricos o diagnostica Panimachaj en modo solo lectura')
    p.add_argument('--station', choices=sorted(STATIONS), required=True)
    p.add_argument('--user', default='root', help='Usuario A850 autorizado (preferir solo lectura)')
    p.add_argument('--start', default='2025-11-14 12:00:00', help='Inicio local GT YYYY-MM-DD HH:MM:SS')
    p.add_argument('--end', default='2025-11-14 18:00:00', help='Fin exclusivo local GT')
    p.add_argument('--out', default='', help='Nombre de CSV nuevo (no sobrescribe)')
    p.add_argument('--ca-file', default='', help='Certificado CA de CDRO para verificar HTTPS')
    p.add_argument('--diagnostic-insecure', action='store_true', help='SOLO diagnóstico: omite TLS dentro de VPN')
    p.add_argument('--max-slots', type=int, default=120, help='Registros por GETDATA 1..150')
    args = p.parse_args()
    if not 1 <= args.max_slots <= MAX_SLOTS:
        p.error('--max-slots debe estar entre 1 y 150')
    if args.diagnostic_insecure and args.ca_file:
        p.error('No combines --ca-file con --diagnostic-insecure')
    try:
        start = datetime.strptime(args.start, '%Y-%m-%d %H:%M:%S').replace(tzinfo=GUATEMALA).astimezone(UTC)
        end = datetime.strptime(args.end, '%Y-%m-%d %H:%M:%S').replace(tzinfo=GUATEMALA).astimezone(UTC)
    except ValueError:
        p.error('Fechas inválidas; utiliza YYYY-MM-DD HH:MM:SS')
    if not start < end or end-start > timedelta(days=2):
        p.error('Selecciona un período válido de máximo 48 horas')
    year=start.astimezone(GUATEMALA).year
    if year < 2024 or year > datetime.now(GUATEMALA).year or (end-timedelta(seconds=1)).astimezone(GUATEMALA).year != year:
        p.error('Utiliza un período dentro de un solo año histórico, desde 2024 hasta el año actual')
    if end > datetime.now(UTC)+timedelta(minutes=5):
        p.error('No se permiten consultas con fecha futura')
    station = STATIONS[args.station]
    print(f"CDRO | A850 CERCAP | {station['name']} | HISTÓRICO {year}")
    print('Solo SELECT y GETDATA: sin cambios al gateway ni a MySQL.')
    password = getpass.getpass(f"Contraseña del A850 para {args.user}: ")
    if not password:
        raise RuntimeError('No se recibió contraseña.')
    client = Client(args.user, password, args.ca_file or None, args.diagnostic_insecure)
    del password
    sensors = get_sensors(client, station)
    all_data = {}
    if args.station == 'panimachaj':
        print('DIAGNÓSTICO: se detectaron DOS canales de precipitación; por seguridad NO se creará CSV.')
        for name in COLUMNS:
            for sid in sensors[name]:
                values, invalid, pages = fetch_sensor(client, sid, start, end, args.max_slots)
                print(f'{name} | sensor_id={sid}: válidos={len(values)} | omitidos={invalid} | páginas={pages}')
                if name == 'Precipitation' and values:
                    for stamp, value in sorted(values.items())[:3]:
                        print(f"  Muestra: {stamp.astimezone(GUATEMALA).strftime('%Y-%m-%d %H:%M:%S')} GT | valor={value}")
        print('Para el diseño se propone el sensor Precipitation 90 provisionalmente. SIN datos y SIN autorización para ingesta; confirmar con Dany/SAC.')
        return
    for name in COLUMNS:
        sid = sensors[name][0]
        values, invalid, pages = fetch_sensor(client, sid, start, end, args.max_slots)
        all_data[name] = values
        print(f'{name}: {len(values)} valores válidos | omitidos={invalid} | consultas={pages}')
    stamp_start = start.astimezone(GUATEMALA).strftime('%Y%m%d_%H%M')
    stamp_end = end.astimezone(GUATEMALA).strftime('%Y%m%d_%H%M')
    out = Path(args.out or f"CDRO_{station['slug']}_{stamp_start}_a_{stamp_end}_{year}.csv")
    if write_csv(out, all_data):
        # Manifiesto de procedencia: liga inequívocamente el CSV con su RTU.
        # No incluye contraseñas ni credenciales.
        digest = hashlib.sha256(out.read_bytes()).hexdigest()
        manifest = {
            'schema': 'cdro-a850-cercap-csv-1',
            'gateway_serial': GATEWAY_ID,
            'rtu_node_id': station['node_id'],
            'station_slug': args.station,
            'station_name': station['name'],
            'sensors': {name: sensors[name][0] for name in COLUMNS},
            'period_start_gt': args.start,
            'period_end_exclusive_gt': args.end,
            'csv_sha256': digest,
            'source': f'A850 addXPI historico {year}; no tiempo real'
        }
        manifest_file = Path(str(out) + '.manifest.json')
        manifest_file.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
        print(f'Manifiesto de integridad: {manifest_file.resolve()}')
    print('Listo. Datos históricos, NO tiempo real. Verifica la calidad antes de publicar.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError, ssl.SSLError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        sys.exit(1)
