FROM node:18-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --registry=https://registry.npmmirror.com --omit=dev
COPY server.js akioi-sso-client.js ./
EXPOSE 8400
CMD ["node", "server.js"]
