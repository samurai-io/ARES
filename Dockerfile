FROM node:24-alpine
ENV NODE_ENV=production \
    ARES_HOST=0.0.0.0 \
    ARES_PORT=4173 \
    ARES_DB_PATH=/var/lib/ares/data/ares-x.sqlite \
    ARES_EVIDENCE_PATH=/var/lib/ares/data/evidence
WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public
RUN mkdir -p /var/lib/ares/data && chown -R node:node /app /var/lib/ares/data
USER node
EXPOSE 4173
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 CMD ["node", "-e", "fetch('http://127.0.0.1:4173/api/v1/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]
CMD ["node", "src/server.js"]
