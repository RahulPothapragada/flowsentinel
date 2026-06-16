FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV TZ=Etc/UTC

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        ninja-build \
        pkg-config \
        ccache \
        gcc-13 g++-13 \
        clang \
        clang-format \
        clang-tidy \
        libclang-rt-18-dev \
        lld \
        libpcap-dev \
        nftables \
        libnftnl-dev \
        libmnl-dev \
        libbpf-dev \
        libmaxminddb-dev \
        mmdb-bin \
        bpftool \
        linux-libc-dev \
        nlohmann-json3-dev \
        libspdlog-dev \
        libgtest-dev \
        libgmock-dev \
        gdb \
        valgrind \
        strace \
        ltrace \
        tcpdump \
        iproute2 \
        iputils-ping \
        netcat-openbsd \
        hping3 \
        git \
        curl \
        ca-certificates \
        sudo \
        vim \
        less \
    && rm -rf /var/lib/apt/lists/*

ARG USERNAME=dev
ARG USER_UID=1001
ARG USER_GID=1001
RUN groupadd --gid ${USER_GID} ${USERNAME} \
    && useradd --uid ${USER_UID} --gid ${USER_GID} -m -s /bin/bash ${USERNAME} \
    && echo "${USERNAME} ALL=(root) NOPASSWD:ALL" > /etc/sudoers.d/${USERNAME} \
    && chmod 0440 /etc/sudoers.d/${USERNAME}

ENV PATH=/usr/lib/ccache:${PATH}
ENV CCACHE_DIR=/home/${USERNAME}/.ccache

USER ${USERNAME}
WORKDIR /workspace

CMD ["sleep", "infinity"]
