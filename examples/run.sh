#!/bin/sh
set -eu

cd "$(dirname "$0")/.."
out=target/example-library
mkdir -p "$out"
"${CC:-cc}" -c -fPIC -fno-stack-protector -fno-asynchronous-unwind-tables \
    examples/library/example.c -o "$out/example.o"
"${CC:-cc}" -shared -nostdlib "$out/example.o" -o "$out/libexample.so"
exec cargo run --example "${1:-linker_load}"
