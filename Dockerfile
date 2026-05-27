FROM node:20-slim

WORKDIR /app

COPY package*.json ./
RUN npm ci --only=production

COPY src/ ./src/
COPY scripts/ ./scripts/

RUN useradd -r -u 1001 depguard
USER depguard

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD node scripts/healthcheck.mjs

CMD ["node", "src/index.js"]
