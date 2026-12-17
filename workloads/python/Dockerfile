# Python-driver workload image, run on the test bed network by
# scripts/capture-all.sh:
#   docker build -t cqltb-workload-python workloads/python
#   docker run --rm --network cqltb --ip 172.30.42.21 cqltb-workload-python --proto 5
FROM python:3.12-slim
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --only-binary=:all: -r /app/requirements.txt
COPY workload.py /app/workload.py
ENTRYPOINT ["python", "/app/workload.py"]
