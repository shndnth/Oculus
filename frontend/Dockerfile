FROM node:20-alpine

WORKDIR /app

COPY package.json /app/package.json
RUN npm install

COPY . /app

# Accept VITE_* build args so Vite can bake them into the bundle at build time
ARG VITE_API_BASE=/api
ARG VITE_ADMIN_API_KEY=""
ARG VITE_ADMIN_MANAGE_API_KEY=""
ARG VITE_PROXY_TARGET=http://backend:8000

ENV VITE_API_BASE=$VITE_API_BASE
ENV VITE_ADMIN_API_KEY=$VITE_ADMIN_API_KEY
ENV VITE_ADMIN_MANAGE_API_KEY=$VITE_ADMIN_MANAGE_API_KEY
ENV VITE_PROXY_TARGET=$VITE_PROXY_TARGET

EXPOSE 5173

CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0", "--port", "5173"]
