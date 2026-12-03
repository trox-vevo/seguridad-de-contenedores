'use strict';
// Pruebas de la logica de auditoria SIN necesidad de Docker (se simulan las salidas de los comandos).
const test = require('node:test');
const assert = require('node:assert');
const c = require('../src/checks');

test('1. usuario: root es vulnerable, uid 10001 es protegido', () => {
  assert.strictEqual(c.evaluarUsuario('uid=0(root) gid=0(root) groups=0(root)').estado, 'vulnerable');
  assert.strictEqual(c.evaluarUsuario('uid=10001(app) gid=10001(app) groups=10001(app)').estado, 'protegido');
  assert.strictEqual(c.evaluarUsuario('basura').estado, 'error');
});

test('2. escritura: distingue escribir, solo lectura y permiso denegado', () => {
  assert.strictEqual(c.evaluarEscritura('ESCRITURA_OK').estado, 'vulnerable');
  const ro = c.evaluarEscritura("sh: can't create /app/backdoor.js: Read-only file system\nESCRITURA_FALLO");
  assert.strictEqual(ro.estado, 'protegido');
  assert.match(ro.resumen, /solo lectura/);
  const pd = c.evaluarEscritura('Permission denied\nESCRITURA_FALLO');
  assert.match(pd.resumen, /permiso denegado/);
  assert.strictEqual(c.evaluarEscritura('???').estado, 'error');
});

test('3. secretos: detecta API_SECRET= pero no API_SECRET_FILE=', () => {
  const malo = c.evaluarSecreto('["PATH=/usr/bin","API_SECRET=qhatu-clave-123"]\n/bin/sh -c #(nop)  ENV API_SECRET=qhatu-clave-123');
  assert.strictEqual(malo.estado, 'vulnerable');
  assert.match(malo.resumen, /qhatu-clave-123/);
  const bueno = c.evaluarSecreto('["PATH=/usr/bin","NODE_ENV=production","API_SECRET_FILE=/run/secrets/api_secret"]');
  assert.strictEqual(bueno.estado, 'protegido');
  assert.ok(bueno.nota);
});

test('4. privilegios: root con capabilities es vulnerable; sin caps y NoNewPrivs es protegido', () => {
  const root = c.evaluarPrivilegios('CapEff:\t00000000a80425fb\nNoNewPrivs:\t0\nCHOWN_OK');
  assert.strictEqual(root.estado, 'vulnerable');
  assert.match(root.resumen, /14 capabilities/);
  const duro = c.evaluarPrivilegios('CapEff:\t0000000000000000\nNoNewPrivs:\t1\nchown: Operation not permitted\nCHOWN_FALLO');
  assert.strictEqual(duro.estado, 'protegido');
  const medio = c.evaluarPrivilegios('CapEff:\t0000000000000000\nNoNewPrivs:\t0\nCHOWN_FALLO');
  assert.strictEqual(medio.estado, 'parcial');
  assert.strictEqual(c.evaluarPrivilegios('nada').estado, 'error');
});

test('5. Trivy: cuenta solo HIGH y CRITICAL, tolera Results nulo', () => {
  const json = {
    Results: [
      { Vulnerabilities: [{ Severity: 'CRITICAL' }, { Severity: 'HIGH' }, { Severity: 'HIGH' }, { Severity: 'LOW' }] },
      { Vulnerabilities: null },
      { Target: 'sin vulnerabilidades' },
    ],
  };
  assert.deepStrictEqual(c.contarVulnerabilidades(json), { CRITICAL: 1, HIGH: 2, total: 3 });
  assert.deepStrictEqual(c.contarVulnerabilidades('{"Results":null}'), { CRITICAL: 0, HIGH: 0, total: 0 });
  assert.strictEqual(c.evaluarTrivy({ CRITICAL: 2, HIGH: 5 }).estado, 'vulnerable');
  assert.strictEqual(c.evaluarTrivy({ CRITICAL: 0, HIGH: 3 }).estado, 'parcial');
  assert.strictEqual(c.evaluarTrivy({ CRITICAL: 0, HIGH: 0 }).estado, 'protegido');
});

test('6. red: puerto publicado es vulnerable, sin puertos es protegido', () => {
  const malo = c.evaluarPuertos('5432/tcp -> 0.0.0.0:5433\n', true);
  assert.strictEqual(malo.estado, 'vulnerable');
  assert.match(malo.resumen, /conectar desde el host/);
  assert.strictEqual(c.evaluarPuertos('', false).estado, 'protegido');
});

test('7. memoria: sin limite asigna 300 MB; con limite el kernel lo mata (137)', () => {
  assert.strictEqual(c.evaluarMemoria({ code: 0, salida: 'ASIGNADO_300MB' }, true).estado, 'vulnerable');
  const ok = c.evaluarMemoria({ code: 137, salida: '' }, true);
  assert.strictEqual(ok.estado, 'protegido');
  assert.match(ok.resumen, /siguio respondiendo/);
  assert.strictEqual(c.evaluarMemoria({ code: 1, salida: 'otra cosa' }, true).estado, 'error');
});

// ---- Orquestacion con un Docker simulado ----
function dockerFalso() {
  const salidas = {
    'vend-inseguro': {
      id: 'uid=0(root) gid=0(root)',
      escribir: 'ESCRITURA_OK',
      priv: 'CapEff:\t00000000a80425fb\nNoNewPrivs:\t0\nCHOWN_OK',
      mem: { code: 0, stdout: 'ASIGNADO_300MB' },
    },
    'vend-seguro': {
      id: 'uid=10001(app) gid=10001(app)',
      escribir: "can't create /app/backdoor.js: Read-only file system\nESCRITURA_FALLO",
      priv: 'CapEff:\t0000000000000000\nNoNewPrivs:\t1\nCHOWN_FALLO',
      mem: { code: 137, stdout: '' },
    },
  };
  const llamadas = [];
  return {
    llamadas,
    exec: async (cont, cmd) => {
      llamadas.push(['exec', cont, ...cmd]);
      const s = salidas[cont];
      const texto = cmd.join(' ');
      if (cmd[0] === 'id') return { code: 0, stdout: s.id, stderr: '' };
      if (texto.includes('backdoor.js &&')) return { code: 0, stdout: s.escribir, stderr: '' };
      if (texto.includes('/proc/self/status')) return { code: 0, stdout: s.priv, stderr: '' };
      if (texto.includes('rm -f')) return { code: 0, stdout: '', stderr: '' };
      if (cmd[0] === 'node') return { code: s.mem.code, stdout: s.mem.stdout, stderr: '' };
      return { code: 1, stdout: '', stderr: 'comando no simulado' };
    },
    docker: async (args) => {
      const t = args.join(' ');
      if (t.startsWith('image inspect')) {
        return args.at(-1).endsWith('inseguro')
          ? { code: 0, stdout: '["API_SECRET=abc123"]', stderr: '' }
          : { code: 0, stdout: '["NODE_ENV=production"]', stderr: '' };
      }
      if (t.startsWith('history')) return { code: 0, stdout: '', stderr: '' };
      if (t.startsWith('port db-inseguro')) return { code: 0, stdout: '5432/tcp -> 0.0.0.0:5433', stderr: '' };
      if (t.startsWith('port db-seguro')) return { code: 0, stdout: '', stderr: '' };
      if (t.startsWith('network inspect')) return { code: 0, stdout: 'true', stderr: '' };
      if (t.startsWith('inspect')) return { code: 0, stdout: args.at(-1) === 'vend-seguro' ? '134217728' : '0', stderr: '' };
      if (t.startsWith('run --rm')) {
        const vulns = args.at(-1).endsWith('inseguro')
          ? [{ Severity: 'CRITICAL' }, { Severity: 'HIGH' }]
          : [];
        return { code: 0, stdout: JSON.stringify({ Results: [{ Vulnerabilities: vulns }] }), stderr: '' };
      }
      return { code: 1, stdout: '', stderr: 'no simulado' };
    },
    conectar: async () => true,
    salud: async () => ({ base_de_datos: 'alcanzable' }),
  };
}

test('correr(): las 7 pruebas pasan de vulnerable (inseguro) a protegido (endurecido)', async () => {
  const ctx = dockerFalso();
  for (const check of c.CHECKS) {
    const r = await c.correr(check.id, ctx);
    assert.strictEqual(r.inseguro.estado, 'vulnerable', `prueba ${check.id} inseguro: ${r.inseguro.resumen}`);
    assert.strictEqual(r.seguro.estado, 'protegido', `prueba ${check.id} seguro: ${r.seguro.resumen}`);
  }
});

test('correr(): la prueba de escritura limpia el archivo plantado', async () => {
  const ctx = dockerFalso();
  await c.correr(2, ctx);
  const limpiezas = ctx.llamadas.filter((l) => l.join(' ').includes('rm -f /app/backdoor.js'));
  assert.strictEqual(limpiezas.length, 2);
});

test('correr(): un fallo en una variante no rompe la otra', async () => {
  const ctx = dockerFalso();
  const exec = ctx.exec;
  ctx.exec = async (cont, cmd) => {
    if (cont === 'vend-inseguro') throw new Error('contenedor caido');
    return exec(cont, cmd);
  };
  const r = await c.correr(1, ctx);
  assert.strictEqual(r.inseguro.estado, 'error');
  assert.match(r.inseguro.resumen, /contenedor caido/);
  assert.strictEqual(r.seguro.estado, 'protegido');
});

test('correr(): rechaza una prueba inexistente', async () => {
  await assert.rejects(() => c.correr(99, dockerFalso()), /No existe la prueba/);
});

test('comprobarEntorno(): avisa si faltan contenedores o si Docker no responde', async () => {
  const sinDocker = await c.comprobarEntorno({ docker: async () => ({ code: 1, stdout: '', stderr: 'x' }) });
  assert.strictEqual(sinDocker.listo, false);
  assert.strictEqual(sinDocker.docker, false);

  const incompleto = await c.comprobarEntorno({
    docker: async (a) => (a[0] === 'version' ? { code: 0, stdout: '27.0.0', stderr: '' } : { code: 0, stdout: 'vend-seguro\r\ndb-seguro\r\n', stderr: '' }),
  });
  assert.strictEqual(incompleto.listo, false);
  assert.deepStrictEqual(incompleto.faltan, ['vend-inseguro', 'db-inseguro']);

  const completo = await c.comprobarEntorno({
    docker: async (a) => (a[0] === 'version' ? { code: 0, stdout: '27.0.0', stderr: '' } : { code: 0, stdout: 'vend-inseguro\nvend-seguro\ndb-inseguro\ndb-seguro\n', stderr: '' }),
  });
  assert.strictEqual(completo.listo, true);
});
