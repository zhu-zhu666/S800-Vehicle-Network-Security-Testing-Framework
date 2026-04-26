#!/bin/bash

set -e

cd "$(dirname "$0")"

if [ ! -d "vsomeip" ]; then
    git clone https://github.com/COVESA/vsomeip.git
fi

cd vsomeip

mkdir -p build
cd build

cmake ..
make -j$(nproc)

echo "vsomeip build complete"
