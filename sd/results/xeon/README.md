# Benchmark results

| Item | Configuration |
| :--- | :--- |
| CPU | Intel Xeon Platinum 8255C (2.50 GHz) |
| Memory | 314.3 GiB |
| Operating system | CentOS Linux 8 |
| Compiler | GCC/G++ 14.2.1 |

Results use 1000 measurements per operation on one CPU core.

| File | Contents |
| :--- | :--- |
| [parameters.md](parameters.md) | SD parameters. |
| [benchmark.md](benchmark.md) | Signature sizes and mean signing and verification times for SDitH v3 and our two versions. |
| [profiling.md](profiling.md) | Five-stage signing and verification timings for the same three implementations. |
| [comparison.md](comparison.md) | Our optimized scheme compared with FAEST v3 and MQOM v3. |
| [samples.json](samples.json) | Raw measurements and build information for the three SDitH-based implementations. |
| [faest-v3.json](faest-v3.json) | FAEST v3 measurements, official benchmark output and version information. |
| [mqom-v3.json](mqom-v3.json) | MQOM v3 measurements, official benchmark output and version information. |
