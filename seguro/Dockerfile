# ============================================================
# VERSION ENDURECIDA
# Se construye desde la raiz del repo:  docker build -f seguro/Dockerfile -t qhatu-vendedores:seguro .
# ============================================================

# ---- Etapa 1: instalar dependencias (herramientas de build no pasan a la imagen final) ----
FROM node:22-alpine AS deps
WORKDIR /app
COPY app/package.json app/package-lock.json ./
# npm ci = instalacion reproducible segun el lockfile; --omit=dev = sin dependencias de desarrollo
RUN npm ci --omit=dev && npm cache clean --force

# ---- Etapa 2: imagen final minima ----
FROM node:22-alpine
ENV NODE_ENV=production
WORKDIR /app

# Se actualizan paquetes del sistema y se quitan npm y yarn: la app solo necesita "node"
RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx \
           /opt/yarn-* /usr/local/bin/yarn /usr/local/bin/yarnpkg

# Usuario sin privilegios (uid 10001, sin shell de login, sin home)
RUN addgroup -S -g 10001 app && adduser -S -u 10001 -G app -H -s /sbin/nologin app

# Los archivos pertenecen a root y son de solo lectura para el usuario "app":
# si alguien compromete el proceso no puede modificar el codigo.
COPY --from=deps /app/node_modules ./node_modules
COPY app/package.json app/server.js ./

USER 10001:10001
EXPOSE 3000

# El secreto NO esta en la imagen: llega en tiempo de ejecucion (/run/secrets/api_secret)
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
