ARG BASE_IMAGE=alt:p11
FROM ${BASE_IMAGE} AS base
RUN if grep -qi '^ID=altlinux' /etc/os-release; then \
      apt-get update && apt-get install -y python3 python3-module-pip glibc-pthread shadow-utils && apt-get clean && rm -rf /var/lib/apt/lists/* /var/cache/apt/*.bin /usr/share/locale/* /usr/share/doc/* /usr/share/man/*; \
    fi \
 && python3 -c 'import sys; assert sys.version_info >= (3, 11), sys.version' \
 && groupadd --gid 10001 app \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app --shell /sbin/nologin app \
 && install -d -o 10001 -g 10001 /var/lib/cmd-signer /var/lib/tap /var/lib/audit /var/lib/key-service
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app

FROM base AS service
ARG APP_DIR
COPY common/requirements.txt /tmp/common.txt
COPY ${APP_DIR}/requirements.txt /tmp/app.txt
RUN python3 -m pip install --no-cache-dir --root-user-action=ignore --break-system-packages -r /tmp/common.txt -r /tmp/app.txt \
 && rm /tmp/common.txt /tmp/app.txt
COPY common/ /app/common/
COPY ${APP_DIR}/ /app/${APP_DIR}/
ARG MODULE
ENV APP_MODULE=${MODULE}
USER 10001
ENTRYPOINT ["sh", "-c", "exec python3 -m \"$APP_MODULE\" \"$@\"", "--"]

FROM service AS scada
COPY --chown=10001 tests/__init__.py /app/tests/__init__.py
COPY --chown=10001 tests/scenarios/ /app/tests/scenarios/
