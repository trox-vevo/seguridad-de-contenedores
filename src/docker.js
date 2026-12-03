'use strict';
/**
 * Utilidades para hablar con Docker (CLI) y con la red local.
 * Se usa spawn SIN shell: los argumentos viajan tal cual (sirve igual en Windows cmd, PowerShell y Linux)
 * y no hay riesgo de inyeccion de comandos.
 */
const { spawn } = require('child_process');
const net = require('net');

/** Ejecuta `docker <args>`. Nunca lanza excepcion: devuelve { code, stdout, stderr }. */
function docker(args, { timeoutMs = 60000 } = {}) {
  return new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let proceso;
    try {
      proceso = spawn('docker', args, { windowsHide: true });
    } catch (e) {
      return resolve({ code: -1, stdout, stderr: e.message });
    }
    const reloj = setTimeout(() => {
      stderr += '\n[tiempo de espera agotado]';
      proceso.kill();
    }, timeoutMs);
    proceso.stdout.on('data', (d) => (stdout += d));
    proceso.stderr.on('data', (d) => (stderr += d));
    proceso.on('error', (e) => {
      clearTimeout(reloj);
      resolve({ code: -1, stdout, stderr: e.code === 'ENOENT' ? 'No se encontro el comando "docker"' : e.message });
    });
    proceso.on('close', (code) => {
      clearTimeout(reloj);
      resolve({ code, stdout, stderr });
    });
  });
}

/** Ejecuta un comando dentro de un contenedor, como lo haria un atacante con acceso al contenedor. */
function exec(contenedor, comando, opciones) {
  return docker(['exec', contenedor, ...comando], opciones);
}

/** Intenta una conexion TCP desde esta maquina. */
function conectar(host, puerto, esperaMs = 1500) {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port: puerto });
    const fin = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(esperaMs);
    socket.once('connect', () => fin(true));
    socket.once('timeout', () => fin(false));
    socket.once('error', () => fin(false));
  });
}

/** Consulta /health del servicio publicado en el host. Devuelve el JSON o null. */
async function salud(puerto) {
  try {
    const r = await fetch(`http://127.0.0.1:${puerto}/health`, { signal: AbortSignal.timeout(4000) });
    return await r.json();
  } catch {
    return null;
  }
}

module.exports = { docker, exec, conectar, salud };
