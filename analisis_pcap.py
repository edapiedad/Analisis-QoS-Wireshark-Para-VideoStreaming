# -*- coding: utf-8 -*-
"""
Script para analizar archivos de captura de red (.pcapng) y calcular métricas de QoS.

Este script está diseñado para el proyecto de tesis que estudia el impacto de VPNs
(OpenVPN, WireGuard) sobre la Calidad de Servicio (QoS) en transmisiones de video
a Facebook Live.

Autor: Eliud Da Piedad
Fecha: 2025-10-18

Funcionalidad:
1.  Recorre recursivamente las carpetas de escenarios (SinVPN, OpenVPN, WireGuard).
2.  Para cada archivo .pcapng, identifica el flujo TCP principal (el que tiene más datos en bytes).
3.  Calcula las siguientes métricas para ese flujo:
    - Retardo (Delay) promedio (ms)
    - Jitter promedio (ms)
    - Rendimiento (Throughput) (Mbps)
    - Tasa de Pérdida de Paquetes (%)
4.  Exporta todos los resultados a un único archivo CSV para su posterior análisis.
"""

import os
import csv
import sys
import subprocess
import re

# ---!! IMPORTANTE: CONFIGURACIÓN DE LA RUTA DE TSHARK !! ---
# Si el script da un error de "archivo no encontrado", es porque no encuentra 'tshark'.
# Proporciona la ruta completa al ejecutable 'tshark.exe' aquí.
TSHARK_PATH = r'C:\Program Files\Wireshark\tshark.exe'


def analizar_captura(filepath):
    """
    Analiza un único archivo .pcapng de la forma más rápida posible usando tshark directamente.
    """
    print(f"\n--- Procesando archivo: {os.path.basename(filepath)} ---")
    
    if not os.path.isfile(TSHARK_PATH):
        print(f"\nERROR CRÍTICO: No se encontró el ejecutable de tshark en la ruta especificada.")
        sys.exit(1)
        
    try:
        # --- Paso 1: Identificar el flujo TCP principal ---
        print("Identificando flujo principal con tshark...")
        command = [TSHARK_PATH, '-r', filepath, '-q', '-z', 'conv,tcp']
        proc = subprocess.run(command, capture_output=True, text=True, check=True, encoding='utf-8')
        output = proc.stdout

        conversations = []
        # La salida de `conv,tcp` tiene al menos 10 columnas si es válida
        for line in output.strip().split('\n'):
            parts = line.split()
            if len(parts) < 10 or parts[1] != '<->': continue
            try:
                endpoint_a, endpoint_b = parts[0], parts[2]
                ip_a, port_a = endpoint_a.rsplit(':', 1)
                ip_b, port_b = endpoint_b.rsplit(':', 1)
                
                total_packets = int(parts[-5])

                # Criterio principal: el número total de bytes (datos)
                value_bytes, unit_bytes = int(parts[-4]), parts[-3].lower()
                multiplier = {'k': 1000, 'm': 1000**2, 'g': 1000**3}.get(unit_bytes[0], 1)
                total_bytes = value_bytes * multiplier

                conversations.append({
                    'packets': total_packets, 
                    'bytes': total_bytes,
                    'ip_a': ip_a, 'port_a': port_a, 
                    'ip_b': ip_b, 'port_b': port_b
                })
            except (ValueError, IndexError): continue

        if not conversations:
            print(f"Advertencia: No se pudieron extraer conversaciones TCP de {filepath}.")
            return None

        # --- FIX: Se ordena la lista para garantizar una selección 100% consistente ---
        conversations.sort(key=lambda x: x['bytes'], reverse=True)
        main_conversation = conversations[0] # La más grande siempre será la primera

        ip_a, port_a = main_conversation['ip_a'], main_conversation['port_a']
        ip_b, port_b = main_conversation['ip_b'], main_conversation['port_b']
        
        print(f"Flujo principal identificado (por bytes): {ip_a}:{port_a} <-> {ip_b}:{port_b} ({main_conversation['packets']} paquetes, {main_conversation['bytes'] / 1e6:.2f} MB)")

        # --- Paso 2: Construir el filtro y extraer TODOS los datos con UNA SOLA LLAMADA a tshark ---
        print("Extrayendo datos de métricas con tshark (método robusto)...")
        
        display_filter = f"(ip.addr == {ip_a} and tcp.port == {port_a}) and (ip.addr == {ip_b} and tcp.port == {port_b})"
        
        fields = [
            '-e', 'frame.time_epoch',         # Timestamp para jitter y duración
            '-e', 'frame.len',                # Tamaño del paquete para throughput
            '-e', 'tcp.analysis.retransmission', # Flag para contar retransmisiones
            '-e', 'tcp.analysis.ack_rtt'      # RTT para calcular el delay
        ]
        
        command = [TSHARK_PATH, '-r', filepath, '-Y', display_filter, '-T', 'fields', '-E', 'separator=\t'] + fields
        
        proc = subprocess.run(command, capture_output=True, text=True, check=True, encoding='utf-8')
        
        # --- Paso 3: Procesar la salida de texto y calcular métricas ---
        print("Calculando métricas a partir de los datos extraídos...")
        
        packet_count = 0
        total_bytes_stream = 0
        retransmissions = 0
        rtt_sum = 0.0
        rtt_count = 0
        
        timestamps = []
        
        raw_output = proc.stdout.strip()
        if not raw_output:
            print(f"Advertencia: El filtro de tshark no devolvió paquetes para la conversación principal en {filepath}. Se omite.")
            return None
            
        for line in raw_output.split('\n'):
            if not line: continue
            packet_count += 1
            parts = line.strip().split('\t')
            
            timestamp_str = parts[0].replace(',', '.') if len(parts) > 0 else '0'
            len_str = parts[1] if len(parts) > 1 else '0'
            retrans_str = parts[2] if len(parts) > 2 else ''
            rtt_str = parts[3].replace(',', '.') if len(parts) > 3 else ''

            timestamps.append(float(timestamp_str))
            total_bytes_stream += int(len_str)
            if retrans_str: retransmissions += 1
            if rtt_str:
                rtt_sum += float(rtt_str)
                rtt_count += 1

        if packet_count < 2:
            print(f"Advertencia: El flujo principal en {filepath} tiene menos de 2 paquetes. Se omite.")
            return None

        # 1. Retardo (Delay)
        delay_avg_ms = (rtt_sum / rtt_count * 1000) if rtt_count > 0 else 0
        
        # 2. Jitter
        inter_arrival_times = [(timestamps[i] - timestamps[i-1]) * 1000 for i in range(1, len(timestamps))]
        diffs = [abs(inter_arrival_times[i] - inter_arrival_times[i-1]) for i in range(1, len(inter_arrival_times))]
        jitter_ms = (sum(diffs) / len(diffs)) if diffs else 0
        
        # 3. Rendimiento (Throughput)
        duration_s = timestamps[-1] - timestamps[0] if len(timestamps) > 1 else 0
        throughput_mbps = (total_bytes_stream * 8) / (duration_s * 1_000_000) if duration_s > 0 else 0

        # 4. Tasa de Pérdida de Paquetes
        packet_loss_rate_percent = (retransmissions / packet_count) * 100 if packet_count > 0 else 0

        print(f"Retardo: {delay_avg_ms:.2f} ms | Jitter: {jitter_ms:.2f} ms | Throughput: {throughput_mbps:.2f} Mbps | Pérdida: {packet_loss_rate_percent:.5f}%")

        return {
            'archivo': os.path.basename(filepath),
            'escenario': os.path.basename(os.path.dirname(filepath)),
            'delay_ms': round(delay_avg_ms, 4),
            'jitter_ms': round(jitter_ms, 4),
            'throughput_mbps': round(throughput_mbps, 4),
            'packet_loss_percent': round(packet_loss_rate_percent, 7), # Mayor precisión para el CSV
            'total_paquetes_flujo': packet_count
        }

    except (subprocess.CalledProcessError) as e:
        print(f"Error de tshark al procesar el archivo {filepath}. Salida del error:\n{e.stderr}")
        return None
    except Exception as e:
        print(f"Error inesperado procesando el archivo {filepath}: {e}")
        return None

def main():
    """
    Función principal que orquesta el proceso de análisis.
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    carpetas_escenarios = [
        os.path.join(base_dir, 'Capturas_SinVPN'),
        os.path.join(base_dir, 'Capturas_OpenVPN'),
        os.path.join(base_dir, 'Capturas_WireGuard')
    ]
    output_csv_file = os.path.join(base_dir, 'resultados_qos_tesis.csv')

    all_results = []

    for carpeta in carpetas_escenarios:
        if not os.path.isdir(carpeta):
            print(f"Advertencia: La carpeta '{carpeta}' no existe. Se omitirá.")
            continue
            
        print(f"\n================ Buscando archivos en: {carpeta} ================")
        # Se ordena la lista de archivos para un procesamiento consistente
        for filename in sorted(os.listdir(carpeta)):
            if filename.endswith(".pcapng"):
                filepath = os.path.join( carpeta, filename)
                resultado = analizar_captura(filepath)
                if resultado:
                    all_results.append(resultado)

    if not all_results:
        print("\nNo se procesaron archivos o no se generaron resultados. No se creará el archivo CSV.")
        return

    print(f"\n================ Exportando resultados a {output_csv_file} ================")
    try:
        with open(output_csv_file, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = [
                'escenario', 'archivo', 'delay_ms', 'jitter_ms', 
                'throughput_mbps', 'packet_loss_percent', 'total_paquetes_flujo'
            ]
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(all_results)
        print("¡Exportación completada exitosamente!")
    except IOError as e:
        print(f"Error al escribir el archivo CSV: {e}")

if __name__ == '__main__':
    main()

