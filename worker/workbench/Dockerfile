# Workbench nfp (docs/adr/0004): image worker + helper `wb`, watchdog idle/TTL, perekam sesi.
# Isi forensik (Zeek+JA4, tshark, nfp.py) identik dengan worker karena dibangun DI ATAS image worker.
# Build butuh context tambahan berisi validator rules milik CI (satu sumber aturan):
#   docker build --build-context rules-validator=.github/scripts ... worker/workbench
ARG BASE_IMAGE=ghcr.io/atoktajuddin/nfp:main

# ---------- stage 1: venv khusus wb (venv worker /opt/venv tidak diubah) ----------
FROM debian:trixie-slim AS wb-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/wb/venv \
 && /opt/wb/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && /opt/wb/venv/bin/pip uninstall -y pip \
 && find /opt/wb/venv -name "__pycache__" -type d -prune -exec rm -rf {} +

# ---------- stage 2: image workbench ----------
FROM ${BASE_IMAGE}
ARG WB_GIT_COMMIT=unknown
ENV WB_GIT_COMMIT=${WB_GIT_COMMIT} \
    WB_WORK_DIR=/work \
    WB_SESSIONS_DIR=/var/lib/wb/sessions \
    HOME=/work \
    EDITOR=nano

# Alat bantu untuk anggota (edit rule, baca JSON). Hanya di workbench, image worker tidak berubah.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nano vim less jq \
 && rm -rf /var/lib/apt/lists/*

COPY --from=wb-build /opt/wb/venv /opt/wb/venv
COPY wbcommon.py watchdog.py wb.py /opt/wb/
COPY --from=rules-validator validate_rules.py /opt/wb/validate_rules.py
COPY bash.bashrc.wb /tmp/bash.bashrc.wb

# `script` (bsdutils) dan bash sudah ada di Debian slim; guard memastikan keduanya tetap ada.
RUN cat /tmp/bash.bashrc.wb >> /etc/bash.bashrc && rm /tmp/bash.bashrc.wb \
 && printf '#!/bin/sh\nexec /opt/wb/venv/bin/python3 /opt/wb/wb.py "$@"\n' > /usr/local/bin/wb \
 && chmod 755 /usr/local/bin/wb \
 && mkdir -p /var/lib/wb/sessions /work \
 && test -x /usr/bin/script && test -x /bin/bash \
 && /opt/wb/venv/bin/python3 -c "import azure.mgmt.appcontainers, azure.monitor.query, azure.storage.blob" \
 && wb --help > /dev/null

WORKDIR /work
ENTRYPOINT ["/opt/wb/venv/bin/python3", "/opt/wb/watchdog.py"]
CMD []
