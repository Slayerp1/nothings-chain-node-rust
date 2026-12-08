# A test node: the static Linux build of `nothings` on a small Alpine base (Alpine adds a
# shell and network tools for poking at a running node). testnet.ps1 copies the binary in.
FROM alpine:3.20

RUN adduser -D -H -u 10001 nothings \
 && mkdir /data && chown nothings:nothings /data && chmod 0700 /data

COPY --chmod=0755 bin/nothings /usr/local/bin/nothings

USER nothings
# Every `nothings` command in the container works on /data and the test network.
ENV NOTHINGS_DIR=/data NOTHINGS_REGTEST=1 NO_COLOR=1
VOLUME /data
EXPOSE 9000
STOPSIGNAL SIGTERM

ENTRYPOINT ["nothings"]
CMD ["node", "--listen", "0.0.0.0:9000"]
