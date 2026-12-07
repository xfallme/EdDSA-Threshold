# Benchmark

This folder contains the benchmark code for the library. It contains a script to run benchmarks for both EdDSA and FROST, and output the results in a CSV file.

## Process

- The script will run benchmarks for both FROST and EdDSA of the library
- EdDSA should be considered as a baseline 
    - ie. on this hardware how long does it take to sign 8, 128, 1024 messages
    - how long does it take to verify 8, 128, 1024 signatures (50:50 real and garbage)
    - keep the same keypair for all runs
- FROST signing in one process
    - how long to create 8, 128, 1024 signatures with 8, 128, 1024 participants
    - how does the data that has to be transfered increase with 8, 128, 1024 participants (only counting raw bytes, not the overhead of the transport layer)
    - since the threshold is the relevant number here, we assume threshold = group size
- repeat all of this for different message sizes, 8 byte, 128 byte, 1024 byte, 16384 byte, for both Ed25519 and Ed448
- take the average of 5 runs, removing the min and max times to avoid outliers
- outputs measurement results in a CSV file with the following columns:
    - Benchmark Type (EdDSA/FROST)
    - Curve (Ed25519/Ed448)
    - Operation (Sign/Verify)
    - Message Size (bytes)
    - Number of Messages
    - Number of Participants (for FROST)
    - Data Transferred (bytes, for FROST)
    - Average Time (ms)