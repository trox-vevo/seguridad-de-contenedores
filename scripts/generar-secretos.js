'use strict';
// Genera secretos aleatorios para la variante endurecida. Los archivos quedan en ./secrets (ignorado por git).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const carpeta = path.join(__dirname, '..', 'secrets');
fs.mkdirSync(carpeta, { recursive: true });

for (const nombre of ['api_secret.txt', 'db_password.txt']) {
  const archivo = path.join(carpeta, nombre);
  if (fs.existsSync(archivo)) {
    console.log(`= ${nombre} ya existe (no se sobrescribe)`);
    continue;
  }
  // 0o644: el contenedor corre como uid 10001 y debe poder leer el archivo montado.
  // Son secretos de DEMO; en produccion los entregaria AWS Secrets Manager.
  fs.writeFileSync(archivo, crypto.randomBytes(24).toString('hex'), { mode: 0o644 });
  console.log(`+ ${nombre} generado`);
}
