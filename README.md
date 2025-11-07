# Analizador de Métricas QoS para Tesis (VPNs y Streaming)

Este repositorio contiene un script de Python (`analisis_pcap.py`) diseñado para automatizar el análisis de métricas de Calidad de Servicio (QoS) a partir de capturas de red (`.pcapng`).

El script fue desarrollado como parte de un proyecto de tesis para evaluar el impacto de diferentes servicios VPN (OpenVPN, WireGuard) en la transmisión de video a Facebook Live, comparado con una conexión sin VPN.

##  Autor

* **Autor:** Eliud Da Piedad
* **Fecha:** 2025-10-18

---

## Funcionalidad Principal

El script realiza las siguientes tareas:

1.  **Análisis Recursivo:** Recorre automáticamente las carpetas de escenarios predefinidas (`Capturas_SinVPN`, `Capturas_OpenVPN`, `Capturas_WireGuard`).
2.  **Identificación de Flujo:** Para cada archivo `.pcapng`, identifica el flujo TCP principal (la conversación con el mayor volumen de bytes), que se asume es la transmisión de video.
3.  **Cálculo de Métricas:** Para ese flujo principal, calcula las siguientes métricas de QoS:
    * **Retardo (Delay):** Promedio de RTT (ms).
    * **Jitter:** Variación en el retardo entre paquetes (ms).
    * **Rendimiento (Throughput):** Tasa de datos promedio (Mbps).
    * **Tasa de Pérdida de Paquetes:** Basada en retransmisiones (%).
4.  **Exportación:** Agrega todos los resultados en un único archivo `resultados_qos_tesis.csv` para un fácil análisis y graficación en herramientas como Excel, R o Pandas.

---

## Requisitos

Para que el script funcione, necesitas tener el siguiente software instalado:

* **Python 3.x:** El script está escrito en Python 3.
* **Wireshark:** El script no usa Wireshark directamente, pero depende de su herramienta de línea de comandos, **`tshark`**.
    * Puedes descargar Wireshark desde [wireshark.org](https://www.wireshark.org/download.html).

---

## Configuración Crítica

Antes de ejecutar el script, debes realizar un paso de configuración manual:

1.  **Instala Wireshark** en tu sistema.
2.  **Encuentra `tshark.exe`:** Localiza la ruta de instalación de `tshark.exe`. Generalmente se encuentra en `C:\Program Files\Wireshark\tshark.exe`.
3.  **Edita el Script:** Abre el archivo `analisis_pcap.py` y modifica la siguiente línea (aproximadamente en la línea 22):

    ```python
    # ---!! IMPORTANTE: CONFIGURACIÓN DE LA RUTA DE TSHARK !! ---
    # Si el script da un error de "archivo no encontrado", es porque no encuentra 'tshark'.
    # Proporciona la ruta completa al ejecutable 'tshark.exe' aquí.
    TSHARK_PATH = r'C:\Program Files\Wireshark\tshark.exe' 
    ```
    Asegúrate de que la ruta en `TSHARK_PATH` coincida **exactamente** con la ubicación de `tshark.exe` en tu computadora.

---

## Estructura de Carpetas

El script espera que organices tus archivos `.pcapng` en una estructura de carpetas específica. El script `analisis_pcap.py` debe estar en la carpeta raíz del proyecto.

```
/ (directorio raíz del proyecto)
├── analisis_pcap.py             <-- El script principal
|
├── Capturas_SinVPN/
│   ├── sin-vpn-test-01.pcapng
│   ├── sin-vpn-test-02.pcapng
│   └── ...
|
├── Capturas_OpenVPN/
│   ├── openvpn-test-01.pcapng
│   ├── openvpn-test-02.pcapng
│   └── ...
|
└── Capturas_WireGuard/
    ├── wireguard-test-01.pcapng
    ├── wireguard-test-02.pcapng
    └── ...
```

    Si tus carpetas tienen nombres diferentes, deberás actualizar la lista `carpetas_escenarios` dentro de la función `main()` en el script.

---

## Uso

Una vez que hayas configurado la ruta de `tshark` y organizado tus archivos de captura:

1.  Abre una terminal o línea de comandos.
2.  Navega hasta la carpeta `Tu_Proyecto/` donde se encuentra `analisis_pcap.py`.
3.  Ejecuta el script:

    ```sh
    python analisis_pcap.py
    ```

El script comenzará a procesar todos los archivos, mostrando el progreso en la terminal. Puede tardar varios minutos dependiendo de la cantidad y el tamaño de los archivos de captura.

---

## Salida

Al finalizar, el script creará un archivo llamado `resultados_qos_tesis.csv` en la misma carpeta. Este contendra los datos de los parametros QoS

---

## Metodología de Cálculo

Las métricas se calculan de la siguiente manera, utilizando los campos extraídos por `tshark` del flujo TCP principal:

* **Flujo Principal:** Se identifica usando `tshark -z conv,tcp` y seleccionando la conversación con el **mayor número total de bytes** transferidos.
* **Retardo (Delay):** Es el promedio de todos los valores de `tcp.analysis.ack_rtt` (Round Trip Time) medidos para el flujo.
* **Jitter:** Se calcula como el promedio de las diferencias absolutas entre los tiempos entre llegadas (`frame.time_epoch`) de paquetes consecutivos.
* **Rendimiento (Throughput):** Se calcula como (Total de Bytes del Flujo * 8) / (Duración Total del Flujo en segundos), expresado en Mbps. La duración es el *timestamp* del último paquete menos el *timestamp* del primer paquete.
* **Pérdida de Paquetes:** Se estima como (Número de Retransmisiones `tcp.analysis.retransmission` / Número Total de Paquetes en el Flujo) * 100.