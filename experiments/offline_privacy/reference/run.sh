#!/bin/sh
set -eu
cd "$(dirname "$0")"
cc -O2 -Wall -Wextra -Werror -fPIC -shared provider.c -lcrypto -o provider.so
python3 controls.py
