FROM oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b
ENV NODE_ENV=production AUTH_DATA_DIR=/data PORT=8080
WORKDIR /app
COPY package.json server.mjs admin.mjs ./
COPY src ./src
# A named volume mounted here inherits this ownership on first use.
RUN mkdir /data && chown bun:bun /data
USER bun
EXPOSE 8080
CMD ["bun", "server.mjs"]
