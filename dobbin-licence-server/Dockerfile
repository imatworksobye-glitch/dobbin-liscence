FROM python:3.12-slim
WORKDIR /app
COPY server.py admin.py ./
ENV PORT=8765 LICENCE_DB=/data/licences.db
VOLUME /data
CMD ["python3","server.py"]
