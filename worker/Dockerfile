# Image worker nfp: Debian 13 slim + Zeek (LTS) + plugin JA4 + tshark + worker Python.
# Build dari folder worker/:
#   docker build --platform linux/amd64 --provenance=false --sbom=false \
#     --build-arg GIT_COMMIT=$(git rev-parse --short HEAD) -t ghcr.io/atoktajuddin/nfp:0.1.0 .
# Tes lokal:
#   docker run --rm -v $PWD:/data <image> run /data/x.pcap --case case-000 --out /data/out --no-tsa
#
# Multi-stage: compiler, cmake, git, perl, dan zkg hanya ada di stage build.
# Image final hanya berisi Debian slim + library runtime yang dibutuhkan.

# ---------- stage 1: build plugin JA4 di atas image Zeek resmi ----------
FROM zeek/zeek:lts AS zeek-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake git libssl-dev \
 && zkg autoconfig --force \
 && zkg install --force --skiptests zeek/foxio/ja4 \
 && zkg list installed > /usr/local/zeek/zkg-installed.txt \
 # zkg memasang plugin dan script JA4 sebagai symlink ke var/lib/zkg/clones.
 # Salin isi aslinya (cp -L) dulu, karena folder clones dihapus di bawah.
 && for d in /usr/local/zeek/lib/zeek/plugins/packages /usr/local/zeek/share/zeek/site/packages; do \
      cp -rL "$d" "$d.real" && rm -rf "$d" && mv "$d.real" "$d"; \
    done \
 # Buang yang tidak dipakai saat runtime: header, library statis Spicy/HILTI,
 # clone sumber zkg, binding Python, dan semua binary selain zeek.
 && rm -rf /usr/local/zeek/include \
           /usr/local/zeek/var/lib/zkg \
           /usr/local/zeek/lib/*.a \
           /usr/local/zeek/lib/zeek/python \
 && find /usr/local/zeek/bin -type f ! -name zeek ! -name zeek-cut -delete \
 && find /usr/local/zeek/bin -type l -delete

# ---------- stage 2: virtualenv Python (pip tidak ikut ke image final) ----------
FROM debian:trixie-slim AS py-build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir -r /tmp/requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip \
 && find /opt/venv -name "__pycache__" -type d -prune -exec rm -rf {} +

# ---------- stage 3: image final ----------
FROM debian:trixie-slim

ARG GIT_COMMIT=unknown
ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/opt/venv/bin:/usr/local/zeek/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    NFP_GIT_COMMIT=${GIT_COMMIT}

# Library runtime Zeek + plugin JA4 (hasil ldd), tshark untuk nomor frame,
# openssl untuk request RFC 3161, python3 untuk worker.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tshark openssl ca-certificates python3 \
      libnode115 libpcap0.8t64 libssl3t64 libmaxminddb0 libzmq5 \
      libuv1t64 libcares2 libnghttp2-14 libbrotli1 zlib1g libzstd1 \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /usr/share/locale/*

COPY --from=zeek-build /usr/local/zeek /usr/local/zeek
COPY --from=py-build /opt/venv /opt/venv
# Build gagal kalau ada symlink rusak atau plugin JA4 tidak ter-load.
RUN mv /usr/local/zeek/zkg-installed.txt /opt/zkg-installed.txt \
 && test -z "$(find /usr/local/zeek -xtype l)" \
 && zeek --version && zeek -N | grep -i ja4

COPY nfp.py /opt/nfp/nfp.py
WORKDIR /work
ENTRYPOINT ["python3", "/opt/nfp/nfp.py"]
CMD ["queue"]
