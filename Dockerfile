FROM node:24-alpine
WORKDIR /app
COPY server/package.json server/package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund
COPY server/ ./
ENV PORT=3000
EXPOSE 3000
CMD ["node", "server.js"]
