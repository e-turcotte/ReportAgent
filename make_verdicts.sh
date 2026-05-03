#!/bin/bash

for verd in results/*; do
    echo "Reading $verd..."
	python read_verdict.py $verd
done
