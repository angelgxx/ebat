FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
ENV XWIN_DIR=/opt/xwin
ENV XWIN_SHIM=/opt/xwin-shim

RUN apt-get update && apt-get install -y --no-install-recommends \
        clang lld llvm curl ca-certificates xz-utils python3 file \
    && rm -rf /var/lib/apt/lists/*

RUN set -e; \
    ml="$(command -v llvm-ml64 || command -v llvm-ml || ls /usr/lib/llvm-*/bin/llvm-ml 2>/dev/null | head -1 || true)"; \
    if [ -z "$ml" ]; then \
        apt-get update && apt-get install -y --no-install-recommends llvm-14 && rm -rf /var/lib/apt/lists/*; \
        ml="$(command -v llvm-ml-14 || ls /usr/lib/llvm-14/bin/llvm-ml)"; \
    fi; \
    ln -sf "$ml" /usr/local/bin/llvm-ml64; \
    /usr/local/bin/llvm-ml64 --version | head -1

COPY xwin-0.10.0-x86_64-unknown-linux-musl/xwin /usr/local/bin/xwin
RUN chmod +x /usr/local/bin/xwin

RUN xwin --accept-license --arch x86_64 splat --output /opt/xwin \
    && echo splatted

RUN mkdir -p /opt/xwin-shim \
    && printf '#include <winsock2.h>\n' > /opt/xwin-shim/Winsock2.h \
    && printf '#include <tlhelp32.h>\n' > /opt/xwin-shim/TlHelp32.h

RUN set -e; \
    clang_bin="$(command -v clang || ls /usr/lib/llvm-*/bin/clang | head -1)"; \
    lld_bin="$(command -v lld || command -v ld.lld || ls /usr/lib/llvm-*/bin/lld | head -1)"; \
    ln -sf "$clang_bin" /usr/local/bin/clang-cl; \
    ln -sf "$lld_bin" /usr/local/bin/lld-link; \
    clang-cl --version | head -1; lld-link --version | head -1

WORKDIR /work
