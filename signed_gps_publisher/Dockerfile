FROM python:3.13-alpine
RUN apk add --no-cache openssl
COPY publisher.py /app/publisher.py
CMD ["python", "-u", "/app/publisher.py"]
