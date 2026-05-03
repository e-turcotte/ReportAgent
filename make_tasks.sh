#!/bin/bash

for dir in cves/*/; do
    echo "Making $dir..."
	python load_cve.py --dir $dir --label real
done
