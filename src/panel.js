#!/usr/bin/env node
'use strict';
/**
 * Panel web local para mostrar la demo en el video: http://localhost:4000
 * Se enlaza SOLO a 127.0.0.1 porque ejecuta comandos de Docker en esta maquina.
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const { CHECKS, correr, comprobarEntorno } = require('./checks');

const PUERTO = Number(process.env.PANEL_PORT || 4000);
const INDEX = path.join(__dirname, '..', 'public', 'index.html');

function responder(res, codigo, cuerpo, tipo = 'application/json; charset=utf-8') {
  res.writeHead(codigo, { 'Content-Type': tipo, 'Cache-Control': 'no-store' });
  res.end(typeof cuerpo === 'string' ? cuerpo : JSON.stringify(cuerpo));
}

let ocupado = false; // las pruebas no se ejecutan en paralelo (comparten contenedores)

const servidor = http.createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && pathname === '/') {
    return responder(res, 200, fs.readFileSync(INDEX, 'utf8'), 'text/html; charset=utf-8');
  }
  if (req.method === 'GET' && pathname === '/api/pruebas') {
    return responder(res, 200, CHECKS.map(({ id, titulo, tactica, ataque, comando, lento }) => ({ id, titulo, tactica, ataque, comando, lento: Boolean(lento) })));
  }
  if (req.method === 'GET' && pathname === '/api/estado') {
    return responder(res, 200, await comprobarEntorno());
  }
  const m = /^\/api\/prueba\/(\d+)$/.exec(pathname);
  if (req.method === 'POST' && m) {
    if (!CHECKS.some((c) => c.id === Number(m[1]))) return responder(res, 404, { error: 'prueba inexistente' });
    if (ocupado) return responder(res, 409, { error: 'hay otra prueba en curso' });
    ocupado = true;
    try {
      return responder(res, 200, await correr(m[1]));
    } finally {
      ocupado = false;
    }
  }
  return responder(res, 404, { error: 'no encontrado' });
});

servidor.listen(PUERTO, '127.0.0.1', () => {
  console.log(`Panel de la demo: http://localhost:${PUERTO}  (Ctrl+C para salir)`);
});
