# Dashboard image: Next.js review console (standalone build).
# NEXT_PUBLIC_API_URL is baked in at build time: it is the address the BROWSER uses to reach the API.
FROM node:22-slim AS build
RUN npm install -g bun@1.3.10
WORKDIR /web
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY . .
ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL \
    NEXT_TELEMETRY_DISABLED=1
RUN bun run build

FROM node:22-slim
WORKDIR /web
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000
COPY --from=build /web/.next/standalone ./
COPY --from=build /web/.next/static ./.next/static
RUN useradd --create-home --uid 10001 web
USER web
EXPOSE 3000
CMD ["node", "server.js"]
