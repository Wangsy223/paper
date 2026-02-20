FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential cmake git wget curl ca-certificates pkg-config \
    libpcap-dev libpcre3-dev libdumbnet-dev zlib1g-dev libluajit-5.1-dev \
    autoconf automake libtool python3 python3-pip libssl-dev && \
    rm -rf /var/lib/apt/lists/*

# Build and install DAQ (packet acquisition library used by Snort)
RUN git clone --depth 1 https://github.com/snort3/daq.git /tmp/daq \
 && cd /tmp/daq && ./bootstrap && ./configure && make -j$(nproc) && make install

# Build and install Snort 3
RUN git clone --depth 1 https://github.com/snort3/snort3.git /tmp/snort3 \
 && cd /tmp/snort3 && ./configure_cmake.sh && cd build && make -j$(nproc) && make install

RUN useradd -ms /bin/bash snort || true
RUN mkdir -p /var/log/snort/rules /var/log/snort/pcaps /var/log/snort/logs /etc/snort && chown -R snort:snort /var/log/snort /etc/snort

WORKDIR /opt/detector
COPY requirements.txt ./
RUN python3 -m pip install --no-cache-dir -r requirements.txt
COPY app.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

EXPOSE 5000
VOLUME ["/var/log/snort"]
USER snort
ENTRYPOINT ["./entrypoint.sh"]
# Detector image with Snort 3 preinstalled (placeholder)
# FROM ubuntu:22.04
# Install Snort 3 and dependencies here
