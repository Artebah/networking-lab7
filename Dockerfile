FROM node:24-alpine
WORKDIR /app
COPY package.json app.js server.js crypto.js openapi.json ./
ENV HOST=0.0.0.0
USER node
EXPOSE 8080
CMD ["node", "server.js"]
