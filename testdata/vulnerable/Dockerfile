FROM ubuntu:latest

ENV API_SECRET=sk_live_hardcoded_secret_12345

ADD app.conf /etc/app/app.conf

RUN apt-get update && apt-get install -y curl

CMD ["echo", "running as root without healthcheck"]
