FROM debian:bookworm-slim

RUN sed -i 's|deb.debian.org|mirrors.tuna.tsinghua.edu.cn|g' /etc/apt/sources.list.d/debian.sources && \
    apt-get update && apt-get install -y --no-install-recommends \
    python3 gcc libc6-dev ca-certificates curl \
    libgnutls30 libglib2.0-0 libnss3 libatk1.0-0 libcups2 \
    libdrm2 libgbm1 libxkbcommon0 libpango-1.0-0 libcairo2 \
    libx11-6 libx11-xcb1 libxext6 libuuid1 libgssapi-krb5-2 \
    libvips42 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Download and extract QQ Linux — specify version via build arg.
# 3.2.36 ships on qqdl.gtimg.cn under a hash-prefixed beta path (see AUR `linuxqq`).
ARG QQ_DEB_URL=https://qqdl.gtimg.cn/qqfile/QQNT/9.9.38/beta/c5991759/linuxqq_3.2.36-55123_amd64.deb
RUN curl -fsSL -o /tmp/qq.deb "${QQ_DEB_URL}" && \
    dpkg -x /tmp/qq.deb /tmp/qq && \
    cp /tmp/qq/opt/QQ/resources/app/wrapper.node /app/ && \
    cp /tmp/qq/opt/QQ/resources/app/package.json /app/ && \
    cp /tmp/qq/opt/QQ/resources/app/sharp-lib/libvips-cpp.so.42 /app/ 2>/dev/null || true && \
    cp /tmp/qq/opt/QQ/resources/app/libbugly.so /app/ 2>/dev/null || true && \
    cp /tmp/qq/opt/QQ/resources/app/libcrbase.so /app/ 2>/dev/null || true && \
    cp /tmp/qq/opt/QQ/resources/app/libunwind.so.8 /app/ 2>/dev/null || true && \
    cp /tmp/qq/opt/QQ/resources/app/libunwind-x86_64.so.8 /app/ 2>/dev/null || true && \
    cp /tmp/qq/opt/QQ/resources/app/libssh2.so.1 /app/ 2>/dev/null || true && \
    python3 -c "import re; m = re.search(rb'QQAppId/(\d+)', open('/tmp/qq/opt/QQ/resources/app/major.node','rb').read()); m and open('/app/appid.txt','w').write(m.group(1).decode())" 2>/dev/null || true && \
    rm -rf /tmp/qq /tmp/qq.deb

COPY symbols.c /app/
RUN gcc -std=c99 -shared -fPIC -o /app/libsymbols.so /app/symbols.c

COPY sign.py hybrid_sign.py pure_cipher.py custom_sbox.bin /app/

ENV LD_LIBRARY_PATH=/app \
    PYTHONUNBUFFERED=1

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

CMD ["python3", "/app/sign.py", "--wrapper", "/app/wrapper.node", "--host", "0.0.0.0", "--port", "8080"]
