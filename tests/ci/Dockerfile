FROM docker:27-dind
RUN apk add --no-cache openssh-server openssh-client rsync coreutils findutils tar iproute2 bash python3 sqlite util-linux && mkdir -p /run/sshd
ARG WEB_TEST=0
RUN if [ "$WEB_TEST" = 1 ]; then apk add --no-cache nginx openssl curl ca-certificates; fi
