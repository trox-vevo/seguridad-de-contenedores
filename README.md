# Qhatu · Demo de seguridad en contenedores

Demo del tema individual **Seguridad en contenedores** (Arquitectura de Software, Universidad de Lima, 2026-2), módulo **Vendedores, Reputación y Disputas** de Qhatu.

El mismo servicio Express se empaqueta de dos formas, **insegura** y **endurecida**, y una auditoría ejecuta 7 pruebas contra ambas asumiendo que un atacante **ya ejecuta comandos dentro del contenedor**.

## Requisitos

- Docker Desktop abierto y en estado *running* (Windows: WSL 2 activo).
- Node.js 18 o superior en el equipo (para la auditoría y el panel; la app corre dentro de Docker).

## Puesta en marcha

```cmd
node scripts\generar-secretos.js
docker compose up -d --build
node src\auditar.js
```

Panel visual (comparación lado a lado): `node src\panel.js` y abrir <http://localhost:4000>.

Apagar y borrar todo: `docker compose down -v`.

También hay atajos: `npm run setup`, `npm run up`, `npm run auditar`, `npm run panel`, `npm run down`.

## Qué contiene

| Servicio | Puerto en el host | Variante |
|---|---|---|
| `vend-inseguro` | 3001 | Root, secreto en la imagen, imagen antigua, sin límites |
| `db-inseguro` | 5433 | PostgreSQL con puerto publicado y contraseña débil |
| `vend-seguro` | 3002 | Usuario 10001, solo lectura, sin capabilities, límites, secreto por archivo |
| `db-seguro` | (ninguno) | PostgreSQL en red interna, sin puertos |

## Las 7 pruebas

| # | Prueba | Táctica |
|---|---|---|
| 1 | Usuario del proceso | Cambiar opciones por defecto |
| 2 | Escritura en el código | Limitar el acceso |
| 3 | Secretos en la imagen | Limitar la exposición |
| 4 | Privilegios (capabilities) | Autorizar actores / mínimo privilegio |
| 5 | Vulnerabilidades (Trivy) | Reducir superficie de ataque |
| 6 | Exposición de la base de datos | Limitar exposición / separar entidades |
| 7 | Límites de memoria | Contener el daño / disponibilidad |

Opciones de la consola: `--solo 3` (una prueba), `--sin-trivy` (omite la 5), `--json`.

## Pruebas automáticas

```cmd
npm test
```

Ejecuta 12 pruebas de la auditoría (con un Docker simulado, no necesitan Docker) y 8 de la API.

## Notas

- La primera ejecución de la prueba 5 descarga la imagen de Trivy y su base de datos de vulnerabilidades: puede tardar varios minutos. Los conteos cambian con el tiempo.
- `secrets/` está en `.gitignore`: no se sube al repositorio.
- El panel solo escucha en `127.0.0.1` porque ejecuta comandos de Docker en tu equipo.
- La variante insegura es **a propósito** vulnerable. No la uses fuera de esta demo.
- Alcance: no se demuestra un escape del contenedor al anfitrión; el secreto en ejecución sigue siendo legible por la aplicación.
