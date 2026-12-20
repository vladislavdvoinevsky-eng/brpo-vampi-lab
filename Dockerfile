FROM python:3.11.11-alpine3.21 AS builder
# FP triage (module 3): builder stage is discarded before runtime; /var/cache/apk is never copied into the final image
# nosemgrep: missing-apk-no-cache
RUN apk --update add bash nano g++
COPY ./requirements.txt /vampi/requirements.txt
WORKDIR /vampi
RUN pip install --no-cache-dir -r requirements.txt

# Build a fresh container, copying across files & compiled parts
FROM python:3.11.11-alpine3.21
COPY . /vampi
WORKDIR /vampi
COPY --from=builder /usr/local/lib /usr/local/lib
COPY --from=builder /usr/local/bin /usr/local/bin
ENV vulnerable=1
ENV tokentimetolive=60

RUN adduser -D -H -s /sbin/nologin vampi && chown -R vampi:vampi /vampi
USER vampi

ENTRYPOINT ["python"]
CMD ["app.py"]
