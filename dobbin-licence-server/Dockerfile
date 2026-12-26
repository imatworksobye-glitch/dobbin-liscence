FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py admin.py order.html owner.html calendar_pair.html ./
ENV PORT=8765 LICENCE_DB=/tmp/licences.db
CMD ["python3","server.py"]
