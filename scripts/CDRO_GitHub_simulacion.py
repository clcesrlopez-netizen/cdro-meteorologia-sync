#!/usr/bin/env python3
"""Consulta addXPI por WireGuard con huella TLS fijada y verifica API CDRO sin escritura.

Solo se debe ejecutar desde un entorno autorizado con WireGuard configurado.
No modifica A850 ni MySQL. No usa checkpoint efímero de GitHub.
"""
from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import hmac
import http.client
import os
import ssl
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

from CDRO_A850_extraer_CERCAP_v08 import (
    STATIONS, COLUMNS, GUATEMALA, UTC, GATEWAY_ID,
    xml_request, elements_named, get_sensors, fetch_sensor,
)
from CDRO_A850_ingesta_CERCAP_v08 import STATIONS as INGEST_STATIONS, post_batch

HOST = '192.168.5.251'
API_URL = 'https://clima.asociacioncdro.org.gt/wp-json/cdro/v1/ingest'
MAX_RESPONSE = 5_000_000


class PinnedA850Client:
    """Verifica la huella del certificado ANTES de enviar autenticacion sobre la misma conexión TLS."""

    def __init__(self, user: str, password: str, cert_hash: str):
        self.user = user
        self.password = password
        expected = cert_hash.strip().lower().replace(':', '')
        if len(expected) != 64 or any(c not in '0123456789abcdef' for c in expected):
            raise ValueError('Huella TLS CDRO_A850_CERT_SHA256 inválida.')
        self.expected = expected
        self.calls = 0

    def call(self, command: str, **attrs):
        if command not in ('select', 'getdata'):
            raise ValueError('Comando no permitido por el diagnóstico.')
        if self.calls:
            time.sleep(0.4)
        self.calls += 1

        # Se deshabilita la CA sólo para realizar pinning en la MISMA conexión TLS,
        # verificando el DER SHA-256 antes de enviar cualquier credencial HTTP.
        conn = http.client.HTTPSConnection(HOST, 443, context=ssl._create_unverified_context(), timeout=35)
        try:
            conn.connect()
            fingerprint = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if not hmac.compare_digest(fingerprint, self.expected):
                raise RuntimeError('Huella HTTPS del A850 distinta; no se enviaron credenciales.')
            credentials = f'{self.user}:{self.password}'.encode('utf-8')
            token = base64.b64encode(credentials).decode('ascii')
            conn.request('POST', '/cgi-bin/addXPI', body=xml_request(command, **attrs), headers={
                'Authorization': 'Basic ' + token,
                'Content-Type': 'application/xml',
                'Accept': 'application/xml',
                'Accept-Encoding': 'identity',
            })
            response = conn.getresponse()
            body = response.read(MAX_RESPONSE + 1)
            if response.status != 200:
                raise RuntimeError(f'A850 HTTP {response.status} en {command}')
            if len(body) > MAX_RESPONSE:
                raise RuntimeError('XML del A850 demasiado grande')
            if response.getheader('Content-Encoding', '').lower() == 'gzip':
                import zlib
                z = zlib.decompressobj(16 + zlib.MAX_WBITS)
                body = z.decompress(body, MAX_RESPONSE + 1)
                if len(body) > MAX_RESPONSE or not z.eof:
                    raise RuntimeError('GZIP excede límite o está incompleto')
            if b'<!DOCTYPE' in body.upper() or b'<!ENTITY' in body.upper():
                raise RuntimeError('XML con entidades no admitidas')
            try:
                doc = ET.fromstring(body)
            except ET.ParseError as exc:
                raise RuntimeError('XML del A850 inválido') from exc
            info = next(iter(elements_named(doc, 'responses_info')), None)
            if info is None or info.get('host_id') != GATEWAY_ID:
                raise RuntimeError('Identidad de gateway distinta a 450208')
            for item in elements_named(doc, 'response_info'):
                result = item.get('result', '').lower()
                if result and result not in ('ok', 'success'):
                    raise RuntimeError(f'A850 rechazó {command}: {result}')
            return doc
        finally:
            conn.close()


def interval(mode):
    if mode == 'historico-2025':
        start_local = datetime(2025, 11, 14, 12, 0, tzinfo=GUATEMALA)
        end_local = datetime(2025, 11, 14, 18, 0, tzinfo=GUATEMALA)
        return start_local.astimezone(UTC), end_local.astimezone(UTC)
    if mode == 'reciente':
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        return now - timedelta(hours=24), now
    raise ValueError('Período desconocido')


def main():
    p = argparse.ArgumentParser(description='CDRO: comprobación A850 -> WordPress, sin escribir')
    p.add_argument('--periodo', choices=['historico-2025', 'reciente'], default='historico-2025')
    p.add_argument('--station', choices=['trigales', 'la-hacienda', 'san-luis', 'all'], default='all')
    args = p.parse_args()

    user = os.environ.get('CDRO_A850_USER', '')
    password = os.environ.get('CDRO_A850_PASSWORD', '')
    cert = os.environ.get('CDRO_A850_CERT_SHA256', '')
    secret = os.environ.get('CDRO_METEO_INGEST_SECRET', '')
    if not user or not password or not cert or len(secret) < 32:
        raise RuntimeError('Falta algún secreto A850, huella HTTPS o CDRO_METEO_INGEST_SECRET')
    client = PinnedA850Client(user, password, cert)
    start, end = interval(args.periodo)
    chosen = (['trigales', 'la-hacienda', 'san-luis'] if args.station == 'all'
              else [args.station])
    print('MODO SIMULACIÓN. Sin escritura A850/MySQL.')
    print('Periodo UTC:', start.isoformat(), 'a', end.isoformat(), '(fin exclusivo)')
    print('Panimachaj: excluida por sensor de precipitación aún no validado.')
    totals = {'filas': 0, 'existentes': 0, 'nuevas': 0, 'insertadas': 0}
    failures = []
    for slug in chosen:
        print('\nESTACIÓN', slug)
        try:
            sensors = get_sensors(client, STATIONS[slug])
            data = {}
            for col in COLUMNS:
                sid = sensors[col][0]
                slots, invalid, pages = fetch_sensor(client, sid, start, end, 120)
                data[col] = slots
                print(f'  {col}: {len(slots)} válidas, {invalid} descartadas, {pages} consulta(s)')
            times = set.intersection(*(set(values) for values in data.values()))
            rows = []
            for dt in sorted(times):
                values = {col: str(data[col][dt]) for col in COLUMNS}
                if all(float(v) == 0 for v in values.values()):
                    print('  Fila de siete ceros omitida.')
                    continue
                rows.append({'timestamp': dt.astimezone(GUATEMALA).strftime('%Y-%m-%d %H:%M:%S'),
                             'values': values})
            print('  Filas completas y no-cero:', len(rows))
            totals['filas'] += len(rows)
            code, rtu_id, _ = INGEST_STATIONS[slug]
            for i in range(0, len(rows), 25):
                result = post_batch(rows[i:i + 25], secret, API_URL,
                                    'dry_run', code, rtu_id, 35)
                totals['existentes'] += int(result.get('already_existing', 0))
                totals['nuevas'] += int(result.get('would_insert', 0))
                totals['insertadas'] += int(result.get('inserted', 0))
        except Exception as exc:
            print('ERROR estación', slug, ':', type(exc).__name__, str(exc), file=sys.stderr)
            failures.append(slug)
    print('\nRESUMEN', totals)
    if totals['insertadas'] != 0:
        raise RuntimeError('La API reportó una escritura inesperada.')
    if failures:
        raise RuntimeError('Estaciones con fallos: ' + ', '.join(failures))
    print('SIMULACIÓN EXITOSA: no se modificaron datos. No implica sincronización automática activada.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError) as exc:
        print('ERROR:', type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(1)
