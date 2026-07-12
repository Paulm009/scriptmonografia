/**
 * Twintro Input Validation PoC
 * ------------------------------------------------------------------
 * Laboratorio controlado para el Capitulo III (Propuesta) de la
 * monografia. Reproduce, en un entorno propio y aislado, el MISMO
 * PATRON de cada hallazgo critico detectado con OWASP ZAP sobre
 * Twintro (Capitulo II), y aplica una version corregida al lado de
 * cada version vulnerable, para poder escanear ambas con ZAP y
 * comparar resultados "antes" / "despues" (Capitulo IV).
 *
 * IMPORTANTE: este servidor NO es Twintro. No contiene su codigo ni
 * sus datos reales. Es una reconstruccion minima del mismo patron de
 * falla, construida por el autor de la monografia, para no modificar
 * ni tocar la infraestructura de produccion de Twintro (ver Alcance).
 * ------------------------------------------------------------------
 */

const express = require('express');
const sanitizeHtml = require('sanitize-html');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = process.env.PORT || 3000;

// ------------------------------------------------------------------
// Almacenamiento en memoria (solo para la demo, no persiste en disco)
// ------------------------------------------------------------------
const messages = []; // { id, content }
const sessions = { 'demo-session-123': { userId: 'user_1' } };
const fakeUsers = new Set(['aguilarkevin825-4gzrtz', 'johnny', 'paulmartinez']);

// ==================================================================
// HALLAZGO 1: Cross-Site Scripting persistente en respuesta JSON
// Replica de: POST/GET https://twintro.com/api/conversations/{id}/messages
// ==================================================================

// --- VULNERABLE ---------------------------------------------------
// El contenido del mensaje se guarda y se devuelve TAL CUAL, sin
// ninguna sanitizacion. Si un cliente llegara a renderizar este JSON
// como HTML (p. ej. innerHTML), el script insertado se ejecutaria.
app.post('/messages', (req, res) => {
  const content = req.body.content || '';
  const entry = { id: messages.length + 1, content };
  messages.push(entry);
  res.status(201).json(entry);
});

app.get('/messages', (req, res) => {
  res.json({ messages });
});

// --- MITIGADO -------------------------------------------------------
// Regla de sanitizacion: se elimina cualquier etiqueta HTML/JS del
// contenido antes de almacenarlo y antes de devolverlo (defensa en
// profundidad: sanear en la entrada Y codificar en la salida).
// sanitize-html con allowedTags: [] y allowedAttributes: {} actua
// como un "allowlist" vacio: solo queda texto plano.
function sanitizeInput(raw) {
  return sanitizeHtml(raw, {
    allowedTags: [],
    allowedAttributes: {},
    disallowedTagsMode: 'discard',
  });
}

const secureMessages = [];

app.post('/messages-secure', (req, res) => {
  const rawContent = req.body.content || '';
  const cleanContent = sanitizeInput(rawContent);
  const entry = { id: secureMessages.length + 1, content: cleanContent };
  secureMessages.push(entry);
  res.status(201).json(entry);
});

app.get('/messages-secure', (req, res) => {
  res.json({ messages: secureMessages });
});

// ==================================================================
// HALLAZGO 2: Divulgacion de informacion sensible en la URL
// (sessionId como query param) / ID de sesion en la reescritura de URL
// Replica de: GET https://twintro.com/api/guest/concierge/events?sessionId=...
// ==================================================================

// --- VULNERABLE ---------------------------------------------------
// El identificador de sesion viaja como parametro de la URL: queda
// registrado en logs del servidor, en el historial del navegador y
// puede filtrarse mediante la cabecera Referer.
app.get('/concierge/events', (req, res) => {
  const { sessionId } = req.query;
  const session = sessions[sessionId];
  if (!session) return res.status(401).json({ error: 'Sesion invalida' });
  res.json({ events: [], userId: session.userId });
});

// --- MITIGADO -------------------------------------------------------
// El identificador de sesion se transporta en una cookie HttpOnly +
// Secure, fuera del alcance de JavaScript y sin quedar registrado en
// URLs, logs ni cabeceras Referer.
app.get('/concierge/events-secure', (req, res) => {
  const sessionId = req.cookies ? req.cookies.sessionId : undefined;
  const authHeader = req.headers['x-session-id']; // alternativa sin cookie-parser
  const sid = sessionId || authHeader;
  const session = sessions[sid];
  if (!session) return res.status(401).json({ error: 'Sesion invalida' });
  res.json({ events: [], userId: session.userId });
});

// ==================================================================
// HALLAZGO 3: Cacheo de URL prefirmada de documentos privados (CVs)
// Replica de: GET https://prod-storage.twintro.com/.../cvs/....docx?X-Amz-...
// ==================================================================

// --- VULNERABLE ---------------------------------------------------
// No se envia ninguna cabecera de control de cache: el navegador (o
// un proxy intermedio) puede almacenar la respuesta, incluyendo la
// URL firmada, incrementando la ventana de exposicion del documento.
app.get('/cv/vulnerable/:file', (req, res) => {
  res.json({
    url: `https://storage.example.com/cvs/${req.params.file}?X-Amz-Signature=demo`,
  });
});

// --- MITIGADO -------------------------------------------------------
// Cache-Control: no-store impide que el navegador o cualquier cache
// intermedia almacene la respuesta que contiene la URL firmada.
app.get('/cv/secure/:file', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({
    url: `https://storage.example.com/cvs/${req.params.file}?X-Amz-Signature=demo`,
  });
});

// ==================================================================
// HALLAZGO 4: Enumeracion de usuarios (Divulgacion - Comentarios
// sospechosos, 211 instancias de twintro.com/@usuario)
// ==================================================================

// --- VULNERABLE ---------------------------------------------------
// El servidor responde de forma distinta segun exista o no el
// usuario (200 vs 404), lo que permite enumerar cuentas validas
// mediante fuerza bruta o rastreo automatizado.
app.get('/profile/vulnerable/:username', (req, res) => {
  if (fakeUsers.has(req.params.username)) {
    return res.json({ username: req.params.username, exists: true });
  }
  return res.status(404).json({ error: 'Usuario no encontrado' });
});

// --- MITIGADO -------------------------------------------------------
// Respuesta uniforme (mismo codigo de estado y forma) exista o no el
// usuario, y sin exponer un listado indexable. Se recomienda ademas
// limitar la tasa de solicitudes (rate limiting) a nivel de gateway.
app.get('/profile/secure/:username', (req, res) => {
  // Siempre 200 con el mismo "shape", exista o no el usuario.
  return res.json({ message: 'Si el perfil existe y es publico, podras verlo aqui.' });
});

// ------------------------------------------------------------------
app.get('/', (req, res) => {
  res.json({
    status: 'ok',
    info: 'PoC de laboratorio - ver README.md para la lista de rutas de prueba',
  });
});

app.listen(PORT, () => {
  console.log(`PoC escuchando en http://localhost:${PORT}`);
});
