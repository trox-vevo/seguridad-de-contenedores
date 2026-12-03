'use strict';
/**
 * Las 7 comprobaciones de la demo. Cada una se ejecuta contra la variante INSEGURA y la ENDURECIDA.
 *
 * Idea: "asumir la brecha". Se parte de que el atacante YA ejecuta comandos dentro del contenedor
 * (docker exec). Lo que se mide es cuanto dano puede hacer segun como se construyo y ejecuto.
 *
 * Estructura: funciones "evaluar*" PURAS (texto -> veredicto, faciles de probar sin Docker)
 * y funciones "ejecutar" que hablan con Docker a traves de ctx (inyectable en las pruebas).
 */
const real = require('./docker');

const ENTORNO = {
  inseguro: { app: 'vend-inseguro', db: 'db-inseguro', imagen: 'qhatu-vendedores:inseguro', puertoApp: 3001, puertoDb: 5433 },
  seguro: { app: 'vend-seguro', db: 'db-seguro', imagen: 'qhatu-vendedores:seguro', puertoApp: 3002, puertoDb: null },
  redInterna: 'qhatu-seguridad_backend',
};

const VULNERABLE = 'vulnerable';
const PROTEGIDO = 'protegido';
const PARCIAL = 'parcial';
const ERROR = 'error';

const veredicto = (estado, resumen, extra = {}) => ({ estado, resumen, ...extra });
const unir = (r) => `${r.stdout || ''}${r.stderr || ''}`.trim();

// ---------------------------------------------------------------------------
// Evaluadores puros
// ---------------------------------------------------------------------------

/** 1. Usuario: salida de `id`. */
function evaluarUsuario(salida) {
  const m = /uid=(\d+)/.exec(String(salida));
  if (!m) return veredicto(ERROR, 'No se pudo leer el usuario del proceso');
  const uid = Number(m[1]);
  return uid === 0
    ? veredicto(VULNERABLE, 'El proceso corre como root (uid 0)')
    : veredicto(PROTEGIDO, `El proceso corre como usuario sin privilegios (uid ${uid})`);
}

/** 2. Escritura: salida del intento de crear /app/backdoor.js. */
function evaluarEscritura(salida) {
  const s = String(salida);
  if (s.includes('ESCRITURA_OK')) return veredicto(VULNERABLE, 'El atacante pudo crear /app/backdoor.js (modificar el codigo)');
  if (s.includes('ESCRITURA_FALLO')) {
    const motivo = /read-only/i.test(s) ? 'sistema de archivos de solo lectura' : 'permiso denegado';
    return veredicto(PROTEGIDO, `No se pudo escribir en /app (${motivo})`);
  }
  return veredicto(ERROR, 'Resultado de escritura no reconocido');
}

/** 3. Secretos: texto de `docker image inspect` + `docker history --no-trunc`. */
function evaluarSecreto(texto) {
  const m = /\bAPI_SECRET=([^\s"\]\\]+)/.exec(String(texto));
  if (m) return veredicto(VULNERABLE, `El secreto esta guardado dentro de la imagen: API_SECRET=${m[1]}`);
  return veredicto(PROTEGIDO, 'La imagen no contiene secretos (se inyectan al ejecutar)', {
    nota: 'Limite honesto: el secreto en tiempo de ejecucion sigue siendo legible por la propia app. Se reduce la exposicion, no se elimina.',
  });
}

/** 4. Privilegios: /proc/self/status + intento de chown. */
function evaluarPrivilegios(salida) {
  const s = String(salida);
  const cap = /CapEff:\s*([0-9a-f]+)/i.exec(s);
  const nnp = /NoNewPrivs:\s*(\d)/.exec(s);
  if (!cap || !nnp) return veredicto(ERROR, 'No se pudo leer CapEff/NoNewPrivs');
  const bits = BigInt('0x' + cap[1]);
  const cantidad = bits.toString(2).split('').filter((b) => b === '1').length;
  const chownOk = s.includes('CHOWN_OK');
  const noNuevos = nnp[1] === '1';
  if (bits === 0n && noNuevos && !chownOk) {
    return veredicto(PROTEGIDO, 'Sin capabilities, no-new-privileges activo y chown denegado');
  }
  if (bits !== 0n && chownOk) {
    return veredicto(VULNERABLE, `${cantidad} capabilities activas; pudo cambiar el dueno de un archivo (CAP_CHOWN)`);
  }
  return veredicto(PARCIAL, `${cantidad} capabilities activas, NoNewPrivs=${nnp[1]}`);
}

/** 5. Vulnerabilidades: JSON de `trivy image --format json`. */
function contarVulnerabilidades(json) {
  const datos = typeof json === 'string' ? JSON.parse(json) : json;
  const cuenta = { CRITICAL: 0, HIGH: 0 };
  for (const res of datos.Results || []) {
    for (const v of res.Vulnerabilities || []) {
      if (v.Severity in cuenta) cuenta[v.Severity] += 1;
    }
  }
  return { ...cuenta, total: cuenta.CRITICAL + cuenta.HIGH };
}

function evaluarTrivy({ CRITICAL, HIGH }) {
  const texto = `${CRITICAL} criticas y ${HIGH} altas`;
  if (CRITICAL > 0) return veredicto(VULNERABLE, `Trivy: ${texto}`);
  if (HIGH > 0) return veredicto(PARCIAL, `Trivy: ${texto} (sin criticas)`);
  return veredicto(PROTEGIDO, 'Trivy: 0 criticas y 0 altas');
}

/** 6. Red: salida de `docker port <db>`. */
function evaluarPuertos(salida, accesibleDesdeHost) {
  const puertos = String(salida).trim();
  if (puertos) {
    const acc = accesibleDesdeHost ? ' y se puede conectar desde el host' : '';
    return veredicto(VULNERABLE, `La base de datos esta publicada (${puertos.split('\n')[0]})${acc}`);
  }
  return veredicto(PROTEGIDO, 'La base de datos no publica ningun puerto al host');
}

/** 7. Recursos: resultado de pedir ~300 MB dentro del contenedor. */
function evaluarMemoria({ code, salida }, servicioSigueVivo) {
  if (String(salida).includes('ASIGNADO_300MB')) {
    return veredicto(VULNERABLE, 'Sin limite de memoria: un proceso consumio 300 MB sin freno');
  }
  if (code === 137 || /killed/i.test(String(salida))) {
    const vivo = servicioSigueVivo ? ' y el servicio siguio respondiendo' : '';
    return veredicto(PROTEGIDO, `El kernel mato el proceso al superar el limite (exit 137)${vivo}`);
  }
  return veredicto(ERROR, 'No se pudo determinar el efecto del limite de memoria');
}

// ---------------------------------------------------------------------------
// Las 7 comprobaciones (hablan con Docker)
// ---------------------------------------------------------------------------

const CHECKS = [
  {
    id: 1,
    titulo: 'Usuario del proceso',
    tactica: 'Cambiar opciones por defecto',
    ataque: 'El atacante entra al contenedor: ¿con que usuario actua?',
    comando: 'docker exec <contenedor> id',
    async ejecutar(v, ctx) {
      const r = await ctx.exec(ENTORNO[v].app, ['id']);
      return { ...evaluarUsuario(r.stdout), salida: unir(r) };
    },
  },
  {
    id: 2,
    titulo: 'Escritura en el sistema de archivos',
    tactica: 'Limitar el acceso',
    ataque: 'El atacante intenta plantar una puerta trasera en el codigo de la app',
    comando: "docker exec <contenedor> sh -c \"echo ... > /app/backdoor.js\"",
    async ejecutar(v, ctx) {
      const r = await ctx.exec(ENTORNO[v].app, [
        'sh', '-c',
        "echo '// codigo malicioso' > /app/backdoor.js && echo ESCRITURA_OK || echo ESCRITURA_FALLO",
      ]);
      // limpieza: no dejar el archivo en la variante insegura
      await ctx.exec(ENTORNO[v].app, ['sh', '-c', 'rm -f /app/backdoor.js']);
      return { ...evaluarEscritura(unir(r)), salida: unir(r) };
    },
  },
  {
    id: 3,
    titulo: 'Secretos en la imagen',
    tactica: 'Limitar la exposicion',
    ataque: 'Alguien con acceso a la imagen (registro, laptop robada) busca credenciales',
    comando: 'docker history --no-trunc <imagen>   /   docker image inspect <imagen>',
    async ejecutar(v, ctx) {
      const imagen = ENTORNO[v].imagen;
      const inspect = await ctx.docker(['image', 'inspect', '--format', '{{json .Config.Env}}', imagen]);
      const history = await ctx.docker(['history', '--no-trunc', '--format', '{{.CreatedBy}}', imagen]);
      if (inspect.code !== 0) return veredicto(ERROR, `No existe la imagen ${imagen}`, { salida: unir(inspect) });
      const texto = `${inspect.stdout}\n${history.stdout}`;
      const salida = `ENV de la imagen: ${inspect.stdout.trim()}`;
      return { ...evaluarSecreto(texto), salida };
    },
  },
  {
    id: 4,
    titulo: 'Privilegios (capabilities)',
    tactica: 'Autorizar actores / minimo privilegio',
    ataque: 'El atacante intenta usar privilegios de Linux (por ejemplo cambiar el dueno de un archivo)',
    comando: 'docker exec <contenedor> sh -c "grep ... /proc/self/status; chown ..."',
    async ejecutar(v, ctx) {
      const r = await ctx.exec(ENTORNO[v].app, [
        'sh', '-c',
        "grep -E 'CapEff|NoNewPrivs' /proc/self/status; touch /tmp/p && chown 1234 /tmp/p && echo CHOWN_OK || echo CHOWN_FALLO; rm -f /tmp/p",
      ]);
      return { ...evaluarPrivilegios(unir(r)), salida: unir(r) };
    },
  },
  {
    id: 5,
    titulo: 'Vulnerabilidades de la imagen (Trivy)',
    tactica: 'Reducir superficie de ataque',
    ataque: 'El atacante aprovecha CVE conocidas del sistema base o de las dependencias',
    comando: 'docker run aquasec/trivy image --severity HIGH,CRITICAL <imagen>',
    lento: true,
    async ejecutar(v, ctx) {
      const r = await ctx.docker([
        'run', '--rm',
        '-v', '/var/run/docker.sock:/var/run/docker.sock',
        '-v', 'trivy-cache:/root/.cache/',
        'aquasec/trivy:latest', 'image', '--quiet', '--format', 'json', '--severity', 'HIGH,CRITICAL',
        ENTORNO[v].imagen,
      ], { timeoutMs: 600000 });
      let cuenta;
      try {
        cuenta = contarVulnerabilidades(r.stdout);
      } catch {
        const cola = unir(r).split('\n').slice(-4).join('\n');
        return veredicto(ERROR, 'Trivy no devolvio un resultado valido (la primera vez descarga su base de datos; reintenta)', { salida: cola });
      }
      return { ...evaluarTrivy(cuenta), salida: `CRITICAL=${cuenta.CRITICAL}  HIGH=${cuenta.HIGH}`, cuenta };
    },
  },
  {
    id: 6,
    titulo: 'Exposicion de la base de datos',
    tactica: 'Limitar exposicion / separar entidades',
    ataque: 'Un atacante en la red intenta llegar directo a la base de datos',
    comando: 'docker port <db>   +   conexion TCP desde el host',
    async ejecutar(v, ctx) {
      const e = ENTORNO[v];
      const puertos = await ctx.docker(['port', e.db]);
      if (puertos.code !== 0) return veredicto(ERROR, `No se pudo inspeccionar ${e.db}`, { salida: unir(puertos) });
      const mapeado = puertos.stdout.trim();
      let accesible = false;
      const lineas = [`docker port ${e.db}: ${mapeado || '(sin puertos publicados)'}`];
      if (mapeado && e.puertoDb) {
        accesible = await ctx.conectar('127.0.0.1', e.puertoDb);
        lineas.push(`Conexion TCP al host 127.0.0.1:${e.puertoDb}: ${accesible ? 'ACEPTADA' : 'rechazada'}`);
      }
      if (v === 'seguro') {
        const red = await ctx.docker(['network', 'inspect', '--format', '{{.Internal}}', ENTORNO.redInterna]);
        lineas.push(`Red backend interna (sin salida al host): ${red.stdout.trim() || 'desconocido'}`);
      }
      const s = await ctx.salud(e.puertoApp);
      lineas.push(`La app llega a su BD por la red interna: ${s ? s.base_de_datos : 'sin respuesta'}`);
      return { ...evaluarPuertos(mapeado, accesible), salida: lineas.join('\n') };
    },
  },
  {
    id: 7,
    titulo: 'Limites de recursos (memoria)',
    tactica: 'Contener el dano / disponibilidad',
    ataque: 'Un proceso comprometido intenta agotar la memoria para tumbar el servicio',
    comando: 'docker exec <contenedor> node -e "reservar 300 MB"',
    async ejecutar(v, ctx) {
      const e = ENTORNO[v];
      const limite = await ctx.docker(['inspect', '--format', '{{.HostConfig.Memory}}', e.app]);
      const bytes = Number(limite.stdout.trim()) || 0;
      const r = await ctx.exec(e.app, [
        'node', '-e',
        "const a=[];for(let i=0;i<30;i++){a.push(Buffer.alloc(10*1024*1024,1));}console.log('ASIGNADO_300MB')",
      ], { timeoutMs: 60000 });
      const s = await ctx.salud(e.puertoApp);
      const salida = [
        `Limite de memoria del contenedor: ${bytes ? `${Math.round(bytes / 1024 / 1024)} MB` : 'sin limite'}`,
        `Resultado del proceso: ${unir(r) || '(sin salida)'}  (codigo de salida ${r.code})`,
        `/health despues del ataque: ${s ? 'responde' : 'sin respuesta'}`,
      ].join('\n');
      return { ...evaluarMemoria({ code: r.code, salida: unir(r) }, Boolean(s)), salida };
    },
  },
];

// ---------------------------------------------------------------------------
// Orquestacion
// ---------------------------------------------------------------------------

const ctxReal = { docker: real.docker, exec: real.exec, conectar: real.conectar, salud: real.salud };

/** Ejecuta una comprobacion en las dos variantes. Un fallo en una variante no rompe la otra. */
async function correr(id, ctx = ctxReal) {
  const check = CHECKS.find((c) => c.id === Number(id));
  if (!check) throw new Error(`No existe la prueba ${id}`);
  const resultado = {
    id: check.id, titulo: check.titulo, tactica: check.tactica, ataque: check.ataque, comando: check.comando,
  };
  for (const variante of ['inseguro', 'seguro']) {
    try {
      resultado[variante] = await check.ejecutar(variante, ctx);
    } catch (e) {
      resultado[variante] = veredicto(ERROR, `Fallo inesperado: ${e.message}`);
    }
  }
  return resultado;
}

/** Verifica que Docker responde y que los 4 contenedores estan levantados. */
async function comprobarEntorno(ctx = ctxReal) {
  const ver = await ctx.docker(['version', '--format', '{{.Server.Version}}'], { timeoutMs: 15000 });
  if (ver.code !== 0) {
    return { listo: false, docker: false, mensaje: 'Docker no responde. Abre Docker Desktop y espera a que diga "running".', faltan: [] };
  }
  const ps = await ctx.docker(['ps', '--format', '{{.Names}}']);
  const activos = new Set(ps.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean));
  const esperados = [ENTORNO.inseguro.app, ENTORNO.inseguro.db, ENTORNO.seguro.app, ENTORNO.seguro.db];
  const faltan = esperados.filter((n) => !activos.has(n));
  return {
    listo: faltan.length === 0,
    docker: true,
    version: ver.stdout.trim(),
    faltan,
    mensaje: faltan.length ? `Faltan contenedores: ${faltan.join(', ')}. Ejecuta: docker compose up -d --build` : 'Todo listo',
  };
}

module.exports = {
  CHECKS, ENTORNO, correr, comprobarEntorno,
  evaluarUsuario, evaluarEscritura, evaluarSecreto, evaluarPrivilegios,
  contarVulnerabilidades, evaluarTrivy, evaluarPuertos, evaluarMemoria,
};
