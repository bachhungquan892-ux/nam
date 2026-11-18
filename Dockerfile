FROM node:20-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --omit=dev
COPY . .
ENV PORT=8080 DB_PATH=/data/keys.db TRUST_PROXY=1
EXPOSE 8080
CMD ["node", "server.js"]
