/**
 * Twintro Input Validation PoC (v2 - navegable)
 * ------------------------------------------------------------------
 * Laboratorio controlado para el Capitulo III (Propuesta) de la
 * monografia. Reproduce, en un entorno propio y aislado, el MISMO
 * PATRON de cada hallazgo critico detectado con OWASP ZAP sobre
 * Twintro (Capitulo II), y aplica una version corregida al lado de
 * cada version vulnerable.
 *
 * Diferencia con la v1: esta version expone paginas HTML reales con
 * enlaces y formularios, para que el Spider de ZAP pueda descubrir
 * todo el sitio solo (sin usar el Manual Request Editor) y el Active
 * Scan pueda atacar los campos de los formularios automaticamente.
 *
 * IMPORTANTE: este servidor NO es Twintro. No contiene su codigo ni
 * sus datos reales. Es una reconstruccion minima del mismo patron de
 * falla, construida por el autor de la monografia, para no modificar
 * ni tocar la infraestructura de produccion de Twintro (ver Alcance).
 * ------------------------------------------------------------------
 */

const express = require('express');
const sanitizeHtml = require('sanitize-html');
const cookieParser = require('cookie-parser');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

const PORT = process.env.PORT || 3000;

const layout = (title, body) => `<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>${title}</title></head>
<body>
  <p><a href="/">&larr; Inicio</a></p>
  <h1>${title}</h1>
  ${body}
</body></html>`;

// ------------------------------------------------------------------
// Almacenamiento en memoria (solo para la demo, no persiste en disco)
// ------------------------------------------------------------------
const messages = []; // vulnerable
const secureMessages = []; // mitigado
const fakeUsers = new Set(['aguilarkevin825-4gzrtz', 'johnny', 'paulmartinez']);

function sanitizeInput(raw) {
  return sanitizeHtml(raw, {
    allowedTags: [],
    allowedAttributes: {},
    disallowedTagsMode: 'discard',
  });
}

// ==================================================================
// PAGINA DE INICIO: enlaces a todo el sitio (esto es lo que el
// Spider de ZAP va a rastrear para descubrir el resto de rutas)
// ==================================================================
app.get('/', (req, res) => {
  res.send(layout('PoC de laboratorio - Twintro', `
    <p>Reconstruccion controlada de los 4 hallazgos criticos del Capitulo II.
    Cada hallazgo tiene una version <b>vulnerable</b> y una <b>mitigada</b>.</p>
    <ol>
      <li><a href="/messages">Mensajeria (XSS persistente)</a> /
          <a href="/messages-secure">version mitigada</a></li>
      <li><a href="/login">Iniciar sesion demo</a> (necesario antes de probar el punto 3)</li>
      <li><a href="/concierge/events?sessionId=demo-session-123">Eventos de Concierge (sesion en URL)</a> /
          <a href="/concierge/events-secure">version mitigada (cookie de sesion)</a></li>
      <li><a href="/cv/vulnerable/cv123.docx">CV firmado (cacheable)</a> /
          <a href="/cv/secure/cv123.docx">version mitigada (no-store)</a></li>
      <li><a href="/profile/vulnerable/johnny">Perfil existente (vulnerable)</a> /
          <a href="/profile/vulnerable/noexiste999">Perfil inexistente (vulnerable)</a> /
          <a href="/profile/secure/johnny">version mitigada</a> /
          <a href="/profile/secure/noexiste999">version mitigada (inexistente)</a></li>
    </ol>
  `));
});

// ==================================================================
// HALLAZGO 1: Cross-Site Scripting persistente
// Replica de: POST/GET https://twintro.com/api/conversations/{id}/messages
// ==================================================================

// --- VULNERABLE ---------------------------------------------------
// El contenido se guarda y se RENDERIZA en la pagina sin ningun tipo
// de escape/encoding: si el navegador de la victima carga esta
// pagina, cualquier <script> insertado por otro usuario se ejecuta.
app.get('/messages', (req, res) => {
  const list = messages.map(m => `<li>${m.content}</li>`).join('');
  res.send(layout('Mensajeria (vulnerable)', `
    <form method="POST" action="/messages">
      <input type="text" name="content" placeholder="Escribe un mensaje" size="50">
      <button type="submit">Enviar</button>
    </form>
    <ul>${list}</ul>
  `));
});

app.post('/messages', (req, res) => {
  const content = req.body.content || '';
  messages.push({ id: messages.length + 1, content });
  res.redirect('/messages');
});

// --- MITIGADO -------------------------------------------------------
// Regla de mitigacion: el contenido se sanea con un allowlist vacio
// de etiquetas ANTES de almacenarlo (defensa en la entrada) y se
// vuelve a sanear antes de insertarlo en el HTML de salida (defensa
// en la salida / defense in depth).
app.get('/messages-secure', (req, res) => {
  const list = secureMessages.map(m => `<li>${sanitizeInput(m.content)}</li>`).join('');
  res.send(layout('Mensajeria (mitigada)', `
    <form method="POST" action="/messages-secure">
      <input type="text" name="content" placeholder="Escribe un mensaje" size="50">
      <button type="submit">Enviar</button>
    </form>
    <ul>${list}</ul>
  `));
});

app.post('/messages-secure', (req, res) => {
  const rawContent = req.body.content || '';
  const cleanContent = sanitizeInput(rawContent);
  secureMessages.push({ id: secureMessages.length + 1, content: cleanContent });
  res.redirect('/messages-secure');
});

// ==================================================================
// HALLAZGO 2: Divulgacion de sesion en la URL / ID de sesion en la
// reescritura de URL
// Replica de: GET https://twintro.com/api/guest/concierge/events?sessionId=...
// ==================================================================

app.get('/login', (req, res) => {
  // Simula un login: entrega la sesion como COOKIE HttpOnly, nunca
  // como parametro de URL.
  res.cookie('sessionId', 'demo-session-123', { httpOnly: true });
  res.send(layout('Sesion iniciada', `
    <p>Cookie de sesion asignada (HttpOnly). Ya puedes visitar la
    <a href="/concierge/events-secure">version mitigada</a> de Concierge.</p>
  `));
});

// --- VULNERABLE ---------------------------------------------------
// El identificador de sesion viaja como parametro de la URL: queda
// registrado en logs del servidor, en el historial del navegador y
// puede filtrarse mediante la cabecera Referer.
app.get('/concierge/events', (req, res) => {
  const { sessionId } = req.query;
  if (sessionId !== 'demo-session-123') {
    return res.status(401).send(layout('No autorizado', '<p>sessionId invalido.</p>'));
  }
  res.send(layout('Eventos (vulnerable: sesion en URL)', '<p>Eventos del usuario autenticado.</p>'));
});

// --- MITIGADO -------------------------------------------------------
// El identificador de sesion viaja en una cookie HttpOnly, fuera del
// alcance de JavaScript y sin quedar registrado en URLs, logs ni
// cabeceras Referer.
app.get('/concierge/events-secure', (req, res) => {
  const sessionId = req.cookies ? req.cookies.sessionId : undefined;
  if (sessionId !== 'demo-session-123') {
    return res.status(401).send(layout('No autorizado', `<p>Debes <a href="/login">iniciar sesion</a> primero.</p>`));
  }
  res.send(layout('Eventos (mitigado: sesion en cookie)', '<p>Eventos del usuario autenticado.</p>'));
});

// ==================================================================
// HALLAZGO 3: Cacheo de URL prefirmada de documentos privados (CVs)
// Replica de: GET https://prod-storage.twintro.com/.../cvs/....docx?X-Amz-...
// ==================================================================

// --- VULNERABLE: sin cabecera de control de cache -------------------
app.get('/cv/vulnerable/:file', (req, res) => {
  res.send(layout('CV firmado (vulnerable)', `
    <p>URL firmada: https://storage.example.com/cvs/${req.params.file}?X-Amz-Signature=demo</p>
  `));
});

// --- MITIGADO: Cache-Control: no-store --------------------------------
app.get('/cv/secure/:file', (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.send(layout('CV firmado (mitigado)', `
    <p>URL firmada: https://storage.example.com/cvs/${req.params.file}?X-Amz-Signature=demo</p>
  `));
});

// ==================================================================
// HALLAZGO 4: Enumeracion de usuarios (211 instancias twintro.com/@usuario)
// ==================================================================

// --- VULNERABLE: 200 si existe, 404 si no (revela cuentas validas) --
app.get('/profile/vulnerable/:username', (req, res) => {
  if (fakeUsers.has(req.params.username)) {
    return res.send(layout('Perfil (vulnerable)', `<p>Perfil de ${req.params.username}.</p>`));
  }
  return res.status(404).send(layout('Perfil (vulnerable)', '<p>Usuario no encontrado.</p>'));
});

// --- MITIGADO: misma respuesta exista o no el usuario ----------------
app.get('/profile/secure/:username', (req, res) => {
  res.send(layout('Perfil (mitigado)', '<p>Si el perfil existe y es publico, podras verlo aqui.</p>'));
});

app.listen(PORT, () => {
  console.log(`PoC escuchando en http://localhost:${PORT}`);
});
