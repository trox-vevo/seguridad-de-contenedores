#!/usr/bin/env node
'use strict';
/**
 * Auditoria por consola: ejecuta las 7 pruebas y muestra inseguro vs endurecido.
 *   node src/auditar.js             -> todas
 *   node src/auditar.js --solo 3    -> solo la prueba 3 (tambien --solo=3)
 *   node src/auditar.js --sin-trivy -> omite la prueba 5 (la mas lenta)
 *   node src/auditar.js --json      -> salida en JSON
 */
const { CHECKS, correr, comprobarEntorno } = require('./checks');

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const pintar = (codigo, t) => (color ? `\x1b[${codigo}m${t}\x1b[0m` : t);
const ETIQUETA = {
  vulnerable: (t) => pintar('1;31', t),
  protegido: (t) => pintar('1;32', t),
  parcial: (t) => pintar('1;33', t),
  error: (t) => pintar('1;35', t),
};

function leerArgumentos(argv) {
  const op = { solo: null, json: false, sinTrivy: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') op.json = true;
    else if (a === '--sin-trivy') op.sinTrivy = true;
    else if (a === '--solo') op.solo = Number(argv[++i]);
    else if (a.startsWith('--solo=')) op.solo = Number(a.split('=')[1]);
  }
  return op;
}

function mostrarVariante(nombre, r) {
  const marca = (ETIQUETA[r.estado] || ((t) => t))(`[${r.estado.toUpperCase()}]`);
  console.log(`   ${nombre.padEnd(10)} ${marca} ${r.resumen}`);
  if (r.salida) {
    for (const linea of r.salida.split('\n')) console.log(pintar('90', `              | ${linea}`));
  }
  if (r.nota) console.log(pintar('90', `              * ${r.nota}`));
}

async function main() {
  const op = leerArgumentos(process.argv.slice(2));
  const entorno = await comprobarEntorno();
  if (!entorno.listo) {
    console.error(`\n[!] ${entorno.mensaje}\n`);
    process.exit(2);
  }

  let ids = CHECKS.map((c) => c.id);
  if (op.solo) ids = ids.filter((i) => i === op.solo);
  if (op.sinTrivy) ids = ids.filter((i) => i !== 5);
  if (!ids.length) {
    console.error('Prueba no valida. Usa un numero del 1 al 7.');
    process.exit(1);
  }

  const resultados = [];
  for (const id of ids) {
    const check = CHECKS.find((c) => c.id === id);
    if (!op.json) {
      console.log(`\n${pintar('1', `${id}. ${check.titulo}`)}  ${pintar('36', `(${check.tactica})`)}`);
      console.log(`   Ataque: ${check.ataque}`);
      if (check.lento) console.log(pintar('90', '   (la primera vez puede tardar varios minutos: Trivy descarga su base de datos)'));
    }
    const r = await correr(id);
    resultados.push(r);
    if (!op.json) {
      mostrarVariante('INSEGURO', r.inseguro);
      mostrarVariante('ENDURECIDO', r.seguro);
    }
  }

  if (op.json) {
    console.log(JSON.stringify(resultados, null, 2));
    return;
  }
  const mejoras = resultados.filter((r) => r.inseguro.estado === 'vulnerable' && ['protegido', 'parcial'].includes(r.seguro.estado)).length;
  console.log(`\nResumen: ${mejoras} de ${resultados.length} pruebas pasan de VULNERABLE (inseguro) a protegido/parcial (endurecido).\n`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
