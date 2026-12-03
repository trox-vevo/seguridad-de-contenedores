# ============================================================
# VERSION INSEGURA (a proposito): solo para demostrar el riesgo.
# NO usar asi en produccion.
# Se construye desde la raiz del repo:  docker build -f inseguro/Dockerfile -t qhatu-vendedores:inseguro .
# ============================================================

# Malo 1: imagen base grande y antigua (arrastra muchas CVE)
FROM node:18

# Malo 2: secreto "quemado" en la imagen (queda en docker history / docker inspect)
ENV API_SECRET=qhatu-clave-super-secreta-123

WORKDIR /app
COPY app/package.json ./

# Malo 3: dependencia antigua con vulnerabilidades conocidas y sin lockfile
RUN npm install express@4.17.1

COPY app/server.js ./

EXPOSE 3000

# Malo 4: no hay instruccion USER -> el proceso corre como root (uid 0)
# Malo 5: sistema de archivos escribible, sin limites de recursos (ver docker-compose.yml)
CMD ["node", "server.js"]
