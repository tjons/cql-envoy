# Node.js-driver workload image, run on the test bed network by
# scripts/capture-all.sh:
#   docker build -t cqltb-workload-node workloads/node
#   docker run --rm --network cqltb --ip 172.30.42.23 cqltb-workload-node --proto 4
FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund
COPY workload.js ./
ENTRYPOINT ["node", "/app/workload.js"]
