# PoC de laboratorio — Propuesta de mitigación (Capítulo III)

Réplica mínima y controlada de los 4 hallazgos críticos detectados con OWASP ZAP
sobre Twintro (Capítulo II), construida para diseñar, implementar y validar
medidas de mitigación **sin tocar la infraestructura de producción de Twintro**.

Este servidor no contiene código ni datos reales de Twintro. Reproduce el mismo
**patrón** de cada falla, como una mini-aplicación web navegable (con enlaces
y formularios reales), para que el Spider de ZAP la pueda rastrear y atacar
automáticamente, sin necesidad de armar peticiones a mano.

## Requisitos

- Node.js 18 o superior
- OWASP ZAP (el mismo que ya usaste para el Capítulo II)

## Instalación y ejecución

```bash
npm install
npm start
```

El servidor queda escuchando en `http://localhost:3000`. Ábrelo en el navegador
para ver la página de inicio con todos los enlaces.

## Mapa de rutas (vulnerable vs. mitigada)

| Hallazgo (Capítulo II) | Ruta vulnerable | Ruta mitigada | Corrección aplicada |
|---|---|---|---|
| Cross-Site Scripting persistente | `/messages` (formulario) | `/messages-secure` (formulario) | Sanitización con `sanitize-html` (allowlist vacío de etiquetas), aplicada en la entrada y en la salida |
| Divulgación de sesión en URL | `/concierge/events?sessionId=...` | `/concierge/events-secure` (requiere cookie de `/login`) | El identificador deja de viajar en la URL; se transporta en cookie HttpOnly |
| Cacheo de URL prefirmada de CV | `/cv/vulnerable/:file` | `/cv/secure/:file` | Cabecera `Cache-Control: no-store` |
| Enumeración de usuarios | `/profile/vulnerable/:username` | `/profile/secure/:username` | Respuesta uniforme (siempre 200, mismo contenido) exista o no el usuario |

## Cómo escanear con ZAP (ya no requiere Manual Request Editor)

1. Con el servidor corriendo, pon `http://localhost:3000/` como URL a atacar
   en ZAP y usa **Spider** normal (clic derecho sobre el sitio → Attack →
   Spider). Como ahora hay enlaces y formularios HTML reales, el Spider va a
   descubrir solo todas las rutas listadas arriba.
2. **Importante para el formulario de mensajes**: en las opciones del Spider
   (engranaje ⚙ antes de iniciar) activa la casilla **"Process Forms"** /
   **"Post forms"**, así el Spider también envía el formulario de `/messages`
   automáticamente con datos de prueba.
3. Antes de escanear, visita manualmente `http://localhost:3000/login` una
   vez en tu navegador (o dentro de ZAP) para que quede registrada esa ruta.
4. Corre **Spider + Active Scan** sobre `http://localhost:3000/` completo.
5. Guarda el reporte: **Report → Generate Report** → HTML → `reporte-antes.html`.
   Este escaneo cubre a la vez las rutas vulnerables y las mitigadas (todas
   están enlazadas desde el inicio). En el reporte vas a ver que las alertas
   (XSS, cache, etc.) solo aparecen sobre `/messages`, `/cv/vulnerable/*`,
   `/concierge/events` y `/profile/vulnerable/*`, **no** sobre sus versiones
   `-secure`. Esa comparación dentro del mismo reporte es la evidencia
   "antes vs. después" que necesitas para el Capítulo III y el Capítulo IV.
6. Si tu tutor pide dos reportes separados en vez de uno combinado, repite el
   Active Scan usando la pestaña **Scope** para incluir primero solo las
   rutas vulnerables y luego solo las mitigadas.

## Nota de alcance

Esta PoC es una simplificación con fines académicos y no reemplaza una
implementación de producción. Las correcciones aquí mostradas ilustran el
principio de mitigación (sanitización de entrada, transporte seguro de sesión,
control de caché, no divulgación por enumeración); su aplicación real sobre
Twintro debería hacerla el equipo de desarrollo de la plataforma dentro de su
propio código base.
