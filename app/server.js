'use strict';
/**
 * Servicio minimo de Vendedores (Qhatu) para la demo de seguridad en contenedores.
 *
 * La aplicacion es IGUAL en las dos versiones (insegura y endurecida): lo unico que cambia
 * es como se construye y se ejecuta el contenedor. Asi se demuestra que la seguridad del
 * contenedor no depende del codigo de la aplicacion.
 */
const express = require('express');
const fs = require('fs');
const net = require('net');
const crypto = require('crypto');

// El secreto puede llegar por archivo (recomendado: secreto montado en /run/secrets)
// o por variable de entorno (lo que hace la version insegura).
function leerSecreto(env = process.env) {
  if (env.API_SECRET_FILE) {
    try {
      return fs.readFileSync(env.API_SECRET_FILE, 'utf8').trim();
    } catch {
      return null;
    }
  }
  return env.API_SECRET || null;
}

// Comprueba si la base de datos responde por TCP (no usa credenciales ni envia datos).
function probarDb(host, puerto, esperaMs = 1000) {
  return new Promise((resolve) => {
    if (!host) return resolve(false);
    const socket = net.connect({ host, port: puerto });
    const terminar = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(esperaMs);
    socket.once('connect', () => terminar(true));
    socket.once('timeout', () => terminar(false));
    socket.once('error', () => terminar(false));
  });
}

function iguales(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const VENDEDORES = [
  { id: 'v-001', comercio: 'Textiles Andinos SAC', dni: '12345678' },
  { id: 'v-002', comercio: 'Cafe del Valle', dni: '87654321' },
  { id: 'v-003', comercio: 'Ceramicas Chavin', dni: '45678912' },
];

const enmascarar = (dni) => `****${dni.slice(-4)}`;

function crearApp({ secreto, dbHost, dbPuerto = 5432 } = {}) {
  const app = express();
  app.disable('x-powered-by');

  app.get('/health', async (_req, res) => {
    res.json({
      estado: 'ok',
      servicio: 'vendedores',
      // uid con el que corre el proceso: 0 = root
      uid: typeof process.getuid === 'function' ? process.getuid() : null,
      secreto_cargado: Boolean(secreto),
      base_de_datos: (await probarDb(dbHost, dbPuerto)) ? 'alcanzable' : 'inalcanzable',
    });
  });

  app.get('/vendedores', (_req, res) => {
    res.json(VENDEDORES.map((v) => ({ id: v.id, comercio: v.comercio, dni: enmascarar(v.dni) })));
  });

  // Operacion sensible: exige la clave de API.
  app.get('/admin/vendedores/:id', (req, res) => {
    const clave = req.get('x-api-key');
    if (!secreto || !clave || !iguales(clave, secreto)) {
      return res.status(401).json({ error: 'clave de API invalida' });
    }
    const v = VENDEDORES.find((x) => x.id === req.params.id);
    if (!v) return res.status(404).json({ error: 'vendedor no encontrado' });
    return res.json(v);
  });

  return app;
}

if (require.main === module) {
  const puerto = Number(process.env.PORT || 3000);
  const app = crearApp({
    secreto: leerSecreto(),
    dbHost: process.env.DB_HOST,
    dbPuerto: Number(process.env.DB_PORT || 5432),
  });
  app.listen(puerto, () => console.log(`vendedores escuchando en :${puerto}`));
}

module.exports = { crearApp, leerSecreto, probarDb, enmascarar };
