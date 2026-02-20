#!/usr/bin/env bash
set -e

# =================================================================
# 脚本名称: install_deps.sh
# 适用环境: Ubuntu 22.04 LTS
# 功能描述: 一键部署支持 Trace 模式的 Snort 3 自动化加固实验环境
# =================================================================

echo "[1/5] 正在安装系统级依赖及编译工具..."
sudo apt-get update
sudo apt-get install -y \
    build-essential \
    cmake \
    git \
    pkg-config \
    libpcap-dev \
    libpcre2-dev \
    libpcre3-dev \
    libgoogle-perftools-dev \
    libdumbnet-dev \
    zlib1g-dev \
    libluajit-5.1-dev \
    autoconf \
    automake \
    libtool \
    python3 \
    python3-pip \
    libssl-dev \
    flex \
    bison \
    libhwloc-dev \
    libgoogle-perftools-dev \
    uuid-dev \
    libxtables-dev \
    libip4tc-dev \
    libip6tc-dev \
    liblzma-dev

# 开启核心转储及调试支持（可选）
sudo apt-get install -y gdb valgrind

echo "[2/5] 正在下载并编译安装 libdaq (DAQ 3.0+)..."
# 注意：Snort 3 必须配合新版 libdaq 使用
cd /tmp
if [ -d "libdaq" ]; then rm -rf libdaq; fi
git clone https://github.com/snort3/libdaq.git
cd libdaq
./bootstrap
./configure
make -j$(nproc)
sudo make install
sudo ldconfig  # 刷新动态库缓存，极其重要

echo "[3/5] 正在下载并编译安装 Snort 3 (开启调试功能)..."
cd /tmp
if [ -d "snort3" ]; then rm -rf snort3; fi
git clone https://github.com/snort3/snort3.git
cd snort3
# --enable-tcmalloc 和 --prefix 确保性能与路径标准
./configure_cmake.sh --prefix=/usr/local --enable-tcmalloc
cd build
make -j$(nproc)
sudo make install
sudo ldconfig

echo "[4/5] 正在配置实验所需的项目目录结构..."
# 创建存放规则、PCAP 和追踪日志的目录
PROJECT_DIR=~/IDS_lab
mkdir -p $PROJECT_DIR/rules
mkdir -p $PROJECT_DIR/data/variants
mkdir -p $PROJECT_DIR/data/trace_logs
mkdir -p $PROJECT_DIR/config

# 赋予当前用户对相关目录的读写权限
sudo chmod -R 777 $PROJECT_DIR

echo "[5/5] 正在安装 Python 自动化驱动核心依赖..."
pip3 install scapy requests python-dotenv pandas

# 验证安装结果
echo "================================================="
echo "环境构建完成！正在进行基本验证："
snort -V
echo "================================================="
echo "提示: 请确保将您的 snort.lua 放置在 $PROJECT_DIR/config/ 中，"
echo "并在 main.py 中通过绝对路径调用 Snort 引擎。"