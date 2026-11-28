# Kvrocks GUI: build the Vue UI, then run the small Node server that serves it and
# proxies Redis-protocol traffic to kvrocks.
FROM node:26-bookworm-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

FROM node:26-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production KVGUI_HOST=0.0.0.0 KVGUI_PORT=8484
COPY package.json ./
# runtime needs only the server's dependencies (the UI libraries are bundled into dist/)
RUN node -e 'const p=require("./package.json");const d=p.dependencies;console.log(["express","ws","ioredis","tunnel-ssh"].map(n=>n+"@"+d[n]).join(" "))' > /tmp/deps \
 && npm install --no-save --omit=dev --no-audit --no-fund $(cat /tmp/deps) \
 && npm cache clean --force
COPY server ./server
# dataset presets; mount a folder here (or set KVGUI_PRESETS_DIR) to add your own
COPY presets ./presets
COPY src/commands.js ./src/commands.js
COPY --from=build /app/dist ./dist
USER node
EXPOSE 8484
HEALTHCHECK --interval=10s --timeout=3s CMD node -e "fetch('http://127.0.0.1:8484/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "server/index.mjs"]
