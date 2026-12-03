'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { crearApp, leerSecreto, enmascarar } = require('../server');

function levantar(opciones) {
  return new Promise((resolve) => {
    const servidor = crearApp(opciones).listen(0, () => {
      resolve({ servidor, base: `http://127.0.0.1:${servidor.address().port}` });
    });
  });
}

test('enmascara el DNI dejando solo los 4 ultimos digitos', () => {
  assert.strictEqual(enmascarar('12345678'), '****5678');
});

test('lee el secreto desde un archivo y quita espacios', () => {
  const archivo = path.join(os.tmpdir(), `secreto-${process.pid}.txt`);
  fs.writeFileSync(archivo, ' clave-de-prueba\n');
  assert.strictEqual(leerSecreto({ API_SECRET_FILE: archivo }), 'clave-de-prueba');
  fs.unlinkSync(archivo);
});

test('lee el secreto desde la variable de entorno si no hay archivo', () => {
  assert.strictEqual(leerSecreto({ API_SECRET: 'desde-env' }), 'desde-env');
});

test('devuelve null si el archivo del secreto no existe o no hay secreto', () => {
  assert.strictEqual(leerSecreto({ API_SECRET_FILE: '/no/existe' }), null);
  assert.strictEqual(leerSecreto({}), null);
});

test('GET /health informa el estado, el uid y que la BD es inalcanzable si no hay host', async () => {
  const { servidor, base } = await levantar({ secreto: 'x' });
  const r = await fetch(`${base}/health`);
  const cuerpo = await r.json();
  servidor.close();
  assert.strictEqual(r.status, 200);
  assert.strictEqual(cuerpo.estado, 'ok');
  assert.strictEqual(cuerpo.secreto_cargado, true);
  assert.strictEqual(cuerpo.base_de_datos, 'inalcanzable');
  assert.ok('uid' in cuerpo);
});

test('GET /vendedores no expone el DNI completo', async () => {
  const { servidor, base } = await levantar({ secreto: 'x' });
  const lista = await (await fetch(`${base}/vendedores`)).json();
  servidor.close();
  assert.strictEqual(lista.length, 3);
  for (const v of lista) assert.match(v.dni, /^\*{4}\d{4}$/);
});

test('la ruta de admin exige la clave de API correcta', async () => {
  const { servidor, base } = await levantar({ secreto: 'clave-real' });
  const sinClave = await fetch(`${base}/admin/vendedores/v-001`);
  const mala = await fetch(`${base}/admin/vendedores/v-001`, { headers: { 'x-api-key': 'otra' } });
  const buena = await fetch(`${base}/admin/vendedores/v-001`, { headers: { 'x-api-key': 'clave-real' } });
  const cuerpo = await buena.json();
  const noExiste = await fetch(`${base}/admin/vendedores/v-999`, { headers: { 'x-api-key': 'clave-real' } });
  servidor.close();
  assert.strictEqual(sinClave.status, 401);
  assert.strictEqual(mala.status, 401);
  assert.strictEqual(buena.status, 200);
  assert.strictEqual(cuerpo.dni, '12345678');
  assert.strictEqual(noExiste.status, 404);
});

test('sin secreto configurado, la ruta de admin siempre responde 401', async () => {
  const { servidor, base } = await levantar({ secreto: null });
  const r = await fetch(`${base}/admin/vendedores/v-001`, { headers: { 'x-api-key': '' } });
  servidor.close();
  assert.strictEqual(r.status, 401);
});
