FROM oven/bun:1.5.0-alpine@sha256:7e147893b5d516a55e86dddb9e2613c9ff255533f43d88ae870f5fc86e897645 AS build
WORKDIR /app
COPY package.json server.mjs admin.mjs ./
COPY src ./src
RUN mkdir /out \
  && bun compile --trim server.mjs --outfile /out/auth-server \
  && bun compile --trim admin.mjs --outfile /out/auth-admin

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ENV NODE_ENV=production AUTH_DATA_DIR=/data PORT=8080
WORKDIR /app
# Preserve bun's uid/gid (1000:1000) so existing auth_data volumes keep their ownership.
RUN apk add --no-cache libstdc++ libgcc \
  && addgroup -g 1000 bun \
  && adduser -D -u 1000 -G bun bun \
  && mkdir /data && chown bun:bun /data
COPY --from=build /out/auth-server /out/auth-admin /app/
USER bun
EXPOSE 8080
CMD ["/app/auth-server"]
