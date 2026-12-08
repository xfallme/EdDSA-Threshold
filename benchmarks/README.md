# Benchmark

This folder contains the benchmark code for the library. It contains a script to run benchmarks for both EdDSA and FROST, and output the results in a CSV file.

## Process

- The script will run benchmarks for both FROST and EdDSA of the library
- EdDSA should be considered as a baseline 
    - ie. on this hardware how long does it take to sign 8, 128, 512 messages
    - how long does it take to verify 8, 128, 512 signatures (50:50 real and garbage)
    - keep the same keypair for all runs
- FROST signing in one process
    - how long to create 8, 128, 512 signatures with 3, 7, 15, 31, 63 participants
    - how does the data that has to be transfered increase with 8, 128, 512 participants (only counting raw bytes, not the overhead of the transport layer)
    - since the threshold is the relevant number here, we assume threshold = group size
    - if possible, the calculations (commitments, signature shares) are done in parallel, but the time is measured from the start of the first participant to the end of the last participant
- repeat all of this for different message sizes, 8 byte, 128 byte, 2048 byte, 16384 byte, for both Ed25519 and Ed448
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

## Running the benchmarks

Have Docker installed and run the following commands to build and run the benchmarks:

```bash
chmod +x run_without_cache.sh
./run_without_cache.sh
```