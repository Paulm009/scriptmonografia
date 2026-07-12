# PoC de laboratorio — Propuesta de mitigación (Capítulo III)

Réplica mínima y controlada de los 4 hallazgos críticos detectados con OWASP ZAP
sobre Twintro (Capítulo II), construida para diseñar, implementar y validar
medidas de mitigación **sin tocar la infraestructura de producción de Twintro**.

Este servidor no contiene código ni datos reales de Twintro. Reproduce el mismo
**patrón** de cada falla para poder escanearlo con ZAP y comparar resultados
antes/después.

## Requisitos

- Node.js 18 o superior
- OWASP ZAP (el mismo que ya usaste para el Capítulo II)

## Instalación y ejecución

```bash
npm install
npm start
```

El servidor queda escuchando en `http://localhost:3000`.

## Mapa de rutas (vulnerable vs. mitigada)

| Hallazgo (Capítulo II) | Ruta vulnerable | Ruta mitigada | Corrección aplicada |
|---|---|---|---|
| Cross-Site Scripting persistente | `POST/GET /messages` | `POST/GET /messages-secure` | Sanitización de entrada con `sanitize-html` (allowlist vacío de etiquetas) |
| Divulgación de sesión en URL | `GET /concierge/events?sessionId=` | `GET /concierge/events-secure` (header `x-session-id`) | El identificador deja de viajar en la URL |
| Cacheo de URL prefirmada de CV | `GET /cv/vulnerable/:file` | `GET /cv/secure/:file` | Cabecera `Cache-Control: no-store` |
| Enumeración de usuarios | `GET /profile/vulnerable/:username` | `GET /profile/secure/:username` | Respuesta uniforme (mismo código y forma) exista o no el usuario |

## Cómo generar la evidencia "antes / después" con ZAP

1. Con el servidor corriendo, abre ZAP y agrega `http://localhost:3000` como nuevo contexto/target.
2. Ejecuta **Spider** y luego **Active Scan** primero solo sobre las rutas `/messages`,
   `/concierge/events`, `/cv/vulnerable/*` y `/profile/vulnerable/*` (las vulnerables).
   Guarda el reporte como `reporte-antes.html` (Report → Generate Report).
3. Repite el mismo escaneo, esta vez solo sobre `/messages-secure`,
   `/concierge/events-secure`, `/cv/secure/*` y `/profile/secure/*`.
   Guarda el reporte como `reporte-despues.html`.
4. Compara el número y tipo de alertas entre ambos reportes: esa comparación es
   el contenido central de "Resultados obtenidos" (Capítulo III) y del
   Capítulo IV (Validación).

## Nota de alcance

Esta PoC es una simplificación con fines académicos y no reemplaza una
implementación de producción. Las correcciones aquí mostradas ilustran el
principio de mitigación (sanitización de entrada, transporte seguro de sesión,
control de caché, no divulgación por enumeración); su aplicación real sobre
Twintro debería hacerla el equipo de desarrollo de la plataforma dentro de su
propio código base.
