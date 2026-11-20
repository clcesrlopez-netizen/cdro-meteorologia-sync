#!/usr/bin/env python3
"""CDRO A850 -> API CDRO Meteorología v0.7, recepción en base institucional.

- Lee el CSV generado por extractor addXPI (no solicita contraseña A850).
- Selección explícita de RTU; Panimachaj bloqueada por doble precipitación.
- Por defecto DRY_RUN: ninguna escritura, revisa 700 mediciones existentes.
- --commit permite insertar solamente registros nuevos después de comprobarlos.
- Autenticación con firma HMAC SHA-256 sobre cuerpo exacto y marca temporal.
- HTTPS con certificado válido es obligatorio. No imprime ni guarda la clave.
"""
from __future__ import annotations

import argparse
import csv
from decimal import Decimal, InvalidOperation
import getpass
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sys
import time
from datetime import datetime, timedelta, timezone
from urllib import error, request

ENDPOINT = 'https://clima.asociacioncdro.org.gt/wp-json/cdro/v1/ingest'
STATIONS = {
    'trigales': ('REF-TRIGALES', 28, 'Aldea los Trigales'),
    'la-hacienda': ('REF-LA-HACIENDA', 6, 'La Hacienda'),
    'san-luis': ('REF-SAN-LUIS', 24, 'Aldea San Luis'),
    # Panimachaj queda deshabilitada hasta recibir la validación técnica de su canal de precipitación.
}

COLS = ('Global Radiation', 'Wind Speed', 'Precipitation', 'Wind Direction',
        'Temperature', 'Relative Humidity', 'Leaf Wetness')
VARIABLES_NONNEGATIVE = {'Global Radiation', 'Wind Speed', 'Precipitation'}


def validate_csv(source: Path) -> list[dict]:
    if not source.is_file():
        raise ValueError(f'No se encontró el archivo {source}')
    if source.stat().st_size > 2 * 1024 * 1024:
        raise ValueError('CSV demasiado grande (máximo 2 MB).')
    rows, seen = [], set()
    with source.open(encoding='utf-8-sig', newline='') as handle:
        reader = csv.DictReader(handle)
        required = ('Timestamp', *COLS)
        if not reader.fieldnames or set(reader.fieldnames) != set(required):
            raise ValueError('CSV con columnas inesperadas: se esperan Timestamp y siete variables A850.')
        for row in reader:
            if len(rows) >= 500:
                raise ValueError('Máximo 500 filas por ejecución para limitar el alcance de la prueba.')
            stamp = row['Timestamp']
            try:
                d = datetime.strptime(stamp, '%Y-%m-%d %H:%M:%S')
            except (TypeError, ValueError):
                raise ValueError(f'Fecha inválida: {stamp}') from None
            if (d.strftime('%Y-%m-%d %H:%M:%S') != stamp or d.year < 2024
                or d.year > datetime.now().year or stamp in seen
                or d > datetime.now(timezone(timedelta(hours=-6))).replace(tzinfo=None) + timedelta(minutes=5)):
                raise ValueError('Fecha repetida, futura o fuera del archivo histórico admitido (2024 en adelante).')
            seen.add(stamp)
            values = {}
            for col in COLS:
                raw = row[col]
                if not isinstance(raw, str):
                    raise ValueError(f'Valor faltante para {col} en {stamp}')
                try:
                    num = Decimal(raw)
                except InvalidOperation:
                    raise ValueError(f'Valor inválido para {col} en {stamp}') from None
                if not num.is_finite():
                    raise ValueError(f'Valor no finito para {col} en {stamp}')
                if abs(num) >= Decimal('1e12') or num.as_tuple().exponent < -8:
                    raise ValueError(f'Precisión fuera del rango de MySQL para {col} en {stamp}')
                if col in VARIABLES_NONNEGATIVE and num < 0:
                    raise ValueError(f'Valor negativo no permitido en {col} en {stamp}')
                if col == 'Relative Humidity' and not (0 <= num <= 100):
                    raise ValueError(f'Humedad fuera de rango en {stamp}')
                if col == 'Wind Direction' and not (0 <= num <= 360):
                    raise ValueError(f'Dirección del viento fuera de rango en {stamp}')
                values[col] = raw
            if all(Decimal(x)==0 for x in values.values()):
                raise ValueError('Siete variables en cero; requiere revisión técnica antes de importar.')
            rows.append({'timestamp': stamp, 'values': values})
    if not rows:
        raise ValueError('Archivo sin registros.')
    rows.sort(key=lambda r: r['timestamp'])
    return rows


def verify_manifest(source: Path, station: str, rtu_id: int):
    """Evita importar un archivo de una estación bajo el código de otra."""
    manifest_path = Path(str(source) + '.manifest.json')
    if not manifest_path.is_file():
        raise ValueError(f'Falta el manifiesto del extractor: {manifest_path.name}. No se cargarán archivos sin procedencia verificada.')
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ValueError('El manifiesto del CSV no es válido.') from exc
    if not isinstance(manifest, dict) or (
        manifest.get('schema') != 'cdro-a850-cercap-csv-1'
        or manifest.get('gateway_serial') != '450208'
        or manifest.get('station_slug') != station
        or manifest.get('rtu_node_id') != rtu_id
    ):
        raise ValueError('El manifiesto no corresponde al gateway/estación seleccionados.')
    if hashlib.sha256(source.read_bytes()).hexdigest() != manifest.get('csv_sha256'):
        raise ValueError('El CSV cambió después de la extracción (SHA-256 no coincide).')
    print(f'Manifiesto verificado: RTU {rtu_id}, SHA-256 correcto.')


def post_batch(batch, secret, url, mode, code, rtu_node_id, timeout):
    body = json.dumps({
        'mode': mode, 'gateway_serial': '450208', 'rtu_node_id': rtu_node_id,
        'station_code': code, 'records': batch,
    }, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    signature = hmac.new(secret.encode('utf-8'),
                         timestamp.encode() + b'.' + nonce.encode() + b'.' + body,
                         hashlib.sha256).hexdigest()
    req = request.Request(url, method='POST', data=body, headers={
        'Content-Type': 'application/json; charset=utf-8',
        'Accept': 'application/json',
        'X-CDRO-Timestamp': timestamp,
        'X-CDRO-Nonce': nonce,
        'X-CDRO-Signature': 'sha256=' + signature,
        'User-Agent': 'CDRO-A850-Ingesta/0.7',
    })
    try:
        # HTTPS certificado por el sistema, SIN modo inseguro.
        with request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(16384)
            data = json.loads(raw.decode('utf-8'))
            if not isinstance(data, dict) or not data.get('ok'):
                raise RuntimeError('WordPress devolvió una respuesta inesperada.')
            if data.get('mode') != mode or data.get('rows') != len(batch):
                raise RuntimeError('Respuesta del servidor no corresponde a la solicitud.')
            return data
    except error.HTTPError as exc:
        message = ''
        try:
            reply = json.loads(exc.read(8192).decode('utf-8'))
            message = reply.get('message', '')
        except (ValueError, UnicodeError, AttributeError):
            pass
        raise RuntimeError(f'WordPress HTTP {exc.code}: {message or "sin detalle"}') from None
    except error.URLError as exc:
        raise RuntimeError(f'Error de conexión HTTPS con WordPress: {exc.reason}') from None


def main():
    parser = argparse.ArgumentParser(description='Verifica o importa histórico A850 en base CDRO institucional por HTTPS')
    parser.add_argument('--file', required=True, help='CSV addXPI generado por extractor; ruta obligatoria')
    parser.add_argument('--station', required=True, choices=sorted(STATIONS), help='Estación destino, seleccionada explícitamente')
    parser.add_argument('--url', default=ENDPOINT, help='URL HTTPS de la API del sitio WordPress CDRO')
    parser.add_argument('--batch-size', type=int, default=25, help='Filas por petición (1..50)')
    parser.add_argument('--validate-only', action='store_true', help='Solo verifica el archivo localmente, no se conecta')
    parser.add_argument('--commit', action='store_true', help='AUTORIZA escribir observaciones nuevas; por defecto solo simula')
    parser.add_argument('--timeout', type=int, default=35, help='Segundos límite por petición HTTPS')
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 50:
        parser.error('--batch-size debe estar entre 1 y 50.')
    if not args.url.startswith('https://') or not args.url.endswith('/wp-json/cdro/v1/ingest'):
        parser.error('La URL debe ser HTTPS y terminar con /wp-json/cdro/v1/ingest')
    code, rtu_node_id, station_label = STATIONS[args.station]
    source = Path(args.file)
    verify_manifest(source, args.station, rtu_node_id)
    rows = validate_csv(source)
    count = len(rows)
    print(f'CSV validado: {count} instantes, {count*7} mediciones. Intervalo: {rows[0]["timestamp"]} a {rows[-1]["timestamp"]} (Guatemala)')
    print(f'Estación destino: {station_label} | RTU {rtu_node_id} | código interno {code} | archivo histórico; NO en vivo')
    if args.validate_only:
        print('Validación local completada. No se contactó al servidor.')
        return
    mode = 'commit' if args.commit else 'dry_run'
    print('MODO:', 'ESCRITURA DE NUEVOS REGISTROS' if args.commit else 'SIMULACIÓN — NO ESCRIBE EN MYSQL')
    secret = getpass.getpass('Clave de ingesta CDRO (NO contraseña A850, WP ni MySQL): ')
    if len(secret) < 32:
        raise ValueError('La clave de ingesta debe tener al menos 32 caracteres.')
    total = {'already_existing': 0, 'would_insert': 0, 'inserted': 0}
    for i in range(0, count, args.batch_size):
        chunk = rows[i:i + args.batch_size]
        result = post_batch(chunk, secret, args.url, mode, code, rtu_node_id, args.timeout)
        for key in total:
            total[key] += result.get(key, 0)
        print(f'Lote {i//args.batch_size+1}: {result["rows"]} fechas | '
              f'existentes={result["already_existing"]} | '
              f'nuevas={result["would_insert"]} | insertadas={result["inserted"]}')
    print('RESUMEN:', total)
    if not args.commit:
        print('SIMULACIÓN COMPLETADA. No se escribió ningún dato en MySQL.')
    else:
        print('IMPORTACIÓN TERMINADA. Solo registros nuevos; calidad pendiente. No equivale a datos en vivo.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        print('ERROR:', exc, file=sys.stderr)
        sys.exit(1)
