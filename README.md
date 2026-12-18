# Shorter VOLE-Based Signatures

This repository implements VOLE-in-the-Head signatures based on syndrome
decoding (SD) and the permuted kernel problem (PKP), as well as an SD-based
ring signature. The code accompanies the full version of our paper, accepted
at **PKC 2027**.

> Boyuan Gao, Zongyang Zhang, Weihan Li, Jianwei Liu, and Jianting Ning.\
> **Elementary-Vector Modeling for Shorter VOLE-Based Signatures from SD and PKP.**\
> [IACR Cryptology ePrint Archive, Report 2026/1722](https://eprint.iacr.org/2026/1722).

## Contents

- [sd/](sd/) implements SD signatures [with](sd/optimized/) and [without](sd/unoptimized/) the multiplication optimization in Section 4.6.
- [pkp/](pkp/) implements the short and fast PKP variants at NIST levels I, III, and V.
- [sd-ring/](sd-ring/) supports the seven ring sizes in Section 6.3.

## Build and run

Run the examples from the repository root on Linux x86-64 with Python 3.8 or
later, Git, tar, Bash, and `taskset`. Replace CPU 0 with an available CPU if needed.

### SD signatures

Use GCC/G++ 14.2 or later, CMake 3.21 or later, and Make on a CPU with AVX2,
AES-NI, and PCLMUL. [prepare.py](prepare.py) fetches SDitH v3 at
[`ce7adf0`](https://github.com/sdith/sdith/commit/ce7adf06476674d4ff990f378f83f9981cd6745b)
and applies [our patch](sd/modeling.patch) to two copies, leaving the baseline unchanged.
To use a local SDitH checkout, append `--source <checkout>` to the preparation command.

```bash
work=$(mktemp -d)
python3 prepare.py sd "$work/sd"
bash "$work/sd/bench/bench.sh" --iterations 1000 --cpu 0
```

The script builds SDitH v3 and both variants of our scheme, checks correctness,
and writes the SD tables and raw samples to `$work/sd/results/<timestamp>/`.
To stop after the checks, replace `--iterations 1000 --cpu 0` with `--build-only`.

### PKP signatures and SD ring signatures

Both use the [shared VOLE code](vole/). Meson fetches XKCP and Catch2.
Use Meson, Ninja, C23 and C++23 compilers, and a CPU with AVX2, AES-NI,
and PCLMULQDQ. The scripts build on first use.

These commands benchmark PKP L1-short and a ring of 64 members.
Set `BENCH_BUILD_ONLY=1` to skip timing and run the signing and verification
tests for all six PKP variants or for a 64-member ring, respectively.

```bash
vole_work=$(mktemp -d)
python3 prepare.py vole "$vole_work/vole"
BENCH_CPU_SET=0 BENCH_SAMPLES=1000 bash "$vole_work/vole/bench_pkp.sh" l1 s
BENCH_CPU_SET=0 BENCH_REPETITIONS=1000 bash "$vole_work/vole/bench_ring.sh" 6
```

- For PKP, choose `l1`, `l3`, or `l5` and `s` (short) or `f` (fast). Omit both arguments to run all six combinations.
- For ring signatures, pass the base-2 logarithm of the ring size (`6`, `10`, `12`, `14`, `16`, `18`, or `20`). The example uses 1000 repetitions as in the paper. The default is 50.
  The script times preprocessing, online signing, and online verification separately.

## Results

### Comparison with SDitH v3, FAEST v3, and MQOM v3

We group the results of Table 11 in the full paper by security level and variant.
PK and Sig. denote public key and signature sizes in bytes. Times are arithmetic
means over 1000 calls per operation.

| Parameters | Scheme | PK (B) | Sig. (B) | PK + Sig. (B) | Sign (ms) | Verify (ms) | Assumption |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **L1-short** | **Ours** | **65** | **3,479** | **3,544** | **3.1949** | **2.7833** | SD over 𝔽₂ |
|  | SDitH‑v3 | 70 | 3,721 | 3,791 | 3.2373 | 2.8337 | SD over 𝔽₂ |
|  | FAEST‑v3 | 32 | 4,066 | 4,098 | 4.2254 | 3.2142 | AES |
|  | FAEST‑EM‑v3 | 32 | 3,466 | 3,498 | 2.9558 | 2.1879 | EM-AES |
|  | MQOM‑v3 CT | 64 | 2,932 | 2,996 | 1.43 | 1.37 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 64 | 2,932 | 2,996 | 2.01 | 2.16 | MQ over 𝔽₁₆ |
| **L1-fast** | **Ours** | **65** | **4,518** | **4,583** | **0.7550** | **0.6726** | SD over 𝔽₂ |
|  | SDitH‑v3 | 70 | 4,914 | 4,984 | 0.7065 | 0.6176 | SD over 𝔽₂ |
|  | FAEST‑v3 | 32 | 5,170 | 5,202 | 0.6994 | 0.4571 | AES |
|  | FAEST‑EM‑v3 | 32 | 4,170 | 4,202 | 0.6078 | 0.3459 | EM-AES |
|  | MQOM‑v3 CT | 64 | 3,316 | 3,380 | 0.51 | 0.48 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 64 | 3,316 | 3,380 | 0.63 | 0.59 | MQ over 𝔽₁₆ |
| **L3-short** | **Ours** | **96** | **7,991** | **8,087** | **11.1936** | **11.1038** | SD over 𝔽₂ |
|  | SDitH‑v3 | 98 | 8,484 | 8,582 | 11.2916 | 11.0258 | SD over 𝔽₂ |
|  | FAEST‑v3 | 48 | 9,410 | 9,458 | 18.4984 | 13.3976 | AES |
|  | FAEST‑EM‑v3 | 48 | 7,874 | 7,922 | 11.3102 | 9.9393 | EM-AES |
|  | MQOM‑v3 CT | 96 | 6,556 | 6,652 | 7.59 | 7.29 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 96 | 6,556 | 6,652 | 10.19 | 9.90 | MQ over 𝔽₁₆ |
| **L3-fast** | **Ours** | **96** | **10,069** | **10,165** | **2.8917** | **2.7083** | SD over 𝔽₂ |
|  | SDitH‑v3 | 98 | 10,852 | 10,950 | 2.7045 | 2.4955 | SD over 𝔽₂ |
|  | FAEST‑v3 | 48 | 11,738 | 11,786 | 2.9982 | 2.2170 | AES |
|  | FAEST‑EM‑v3 | 48 | 9,818 | 9,866 | 2.0155 | 1.4541 | EM-AES |
|  | MQOM‑v3 CT | 96 | 7,564 | 7,660 | 2.28 | 2.19 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 96 | 7,660 | 7,756 | 2.63 | 2.48 | MQ over 𝔽₁₆ |
| **L5-short** | **Ours** | **124** | **14,204** | **14,328** | **17.3437** | **17.0109** | SD over 𝔽₂ |
|  | SDitH‑v3 | 132 | 15,147 | 15,279 | 17.8155 | 17.5501 | SD over 𝔽₂ |
|  | FAEST‑v3 | 48 | 16,626 | 16,674 | 22.1517 | 21.2283 | AES |
|  | FAEST‑EM‑v3 | 64 | 14,554 | 14,618 | 17.6482 | 16.3320 | EM-AES |
|  | MQOM‑v3 CT | 128 | 12,100 | 12,228 | 11.68 | 11.35 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 128 | 11,716 | 11,844 | 14.61 | 14.42 | MQ over 𝔽₁₆ |
| **L5-fast** | **Ours** | **124** | **17,668** | **17,792** | **4.5417** | **4.1551** | SD over 𝔽₂ |
|  | SDitH‑v3 | 132 | 19,144 | 19,276 | 4.1645 | 3.8699 | SD over 𝔽₂ |
|  | FAEST‑v3 | 48 | 20,856 | 20,904 | 3.7554 | 2.9043 | AES |
|  | FAEST‑EM‑v3 | 64 | 18,084 | 18,148 | 3.2039 | 2.4368 | EM-AES |
|  | MQOM‑v3 CT | 128 | 13,540 | 13,668 | 5.12 | 4.62 | MQ over 𝔽₁₆ |
|  | MQOM‑v3 OT | 128 | 13,380 | 13,508 | 6.13 | 5.19 | MQ over 𝔽₁₆ |

For PKP and ring signature results, see Appendix B.2 and Section 6.3 of the
full paper, respectively.

### Benchmark environment

We ran all benchmarks on a single core with profiling enabled for the
SDitH-based implementations. For [FAEST v3](https://github.com/faest-sign/faest-arch-opt)
and [MQOM v3](https://github.com/mqom/mqom-v3), we used the official benchmark
drivers and build settings.

| Item | Configuration |
| :--- | :--- |
| CPU | AMD Ryzen 9 3900X (3.80 GHz) |
| Memory | 62.7 GiB |
| Operating system | Ubuntu 22.04.5 LTS |
| Compiler | GCC/G++ 14.3.0 |

[Raw SD measurements](sd/results/ryzen/samples.json) · [All Ryzen results](sd/results/ryzen/) · [Intel Xeon Platinum 8255C results](sd/results/xeon/)

### SD parameters

Both variants at each level use the same SD parameters and the optimal
representative sets from Section 3.5. The encoding length is η and the
degree bound is d.

| Level | n | n-k | w | η | d |
| :--- | ---: | ---: | ---: | ---: | ---: |
| L1 | 16,896 | 392 | 44 | 10 | 4 |
| L3 | 20,160 | 576 | 70 | 12 | 3 |
| L5 | 26,255 | 736 | 89 | 12 | 3 |

### Effect of the multiplication optimization

`w/o §4.6` denotes our scheme without the multiplication optimization.
In this table and the profiling tables, percentages are relative to SDitH v3.
A negative value means a smaller signature or a faster operation.

| Parameters | Scheme | Size (B) | Sign (ms) | Verify (ms) |
| :--- | :--- | ---: | ---: | ---: |
| **L1-short** | SDitH‑v3 | 3,721 | 3.2373 | 2.8337 |
|  | w/⁠o §4.6 | 3,479(−6.50%) | 3.6028(+11.29%) | 2.9149(+2.87%) |
|  | **Ours** | **3,479(−6.50%)** | **3.1949(−1.31%)** | **2.7833(−1.78%)** |
| **L1-fast** | SDitH‑v3 | 4,914 | 0.7065 | 0.6176 |
|  | w/⁠o §4.6 | 4,518(−8.06%) | 1.1527(+63.16%) | 0.8104(+31.22%) |
|  | **Ours** | **4,518(−8.06%)** | **0.7550(+6.87%)** | **0.6726(+8.91%)** |
| **L3-short** | SDitH‑v3 | 8,484 | 11.2916 | 11.0258 |
|  | w/⁠o §4.6 | 7,991(−5.81%) | 12.9852(+15.00%) | 11.3872(+3.28%) |
|  | **Ours** | **7,991(−5.81%)** | **11.1936(−0.87%)** | **11.1038(+0.71%)** |
| **L3-fast** | SDitH‑v3 | 10,852 | 2.7045 | 2.4955 |
|  | w/⁠o §4.6 | 10,069(−7.22%) | 4.7119(+74.23%) | 3.1441(+25.99%) |
|  | **Ours** | **10,069(−7.22%)** | **2.8917(+6.92%)** | **2.7083(+8.53%)** |
| **L5-short** | SDitH‑v3 | 15,147 | 17.8155 | 17.5501 |
|  | w/⁠o §4.6 | 14,204(−6.23%) | 19.7549(+10.89%) | 17.6516(+0.58%) |
|  | **Ours** | **14,204(−6.23%)** | **17.3437(−2.65%)** | **17.0109(−3.07%)** |
| **L5-fast** | SDitH‑v3 | 19,144 | 4.1645 | 3.8699 |
|  | w/⁠o §4.6 | 17,668(−7.71%) | 6.9285(+66.37%) | 4.7951(+23.91%) |
|  | **Ours** | **17,668(−7.71%)** | **4.5417(+9.06%)** | **4.1551(+7.37%)** |

### Profiling results

For L1-short, the optimization in Section 4.6 reduces the time spent on
constraints and proof generation from 0.5382 ms to 0.1437 ms per signature.

#### L1

| Stage | Scheme | Sign short (ms) | Sign fast (ms) | Verify short (ms) | Verify fast (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **VOLE-generation** | SDitH‑v3 | 2.4713 | 0.2645 | 2.4854 | 0.2668 |
|  | w/⁠o §4.6 | 2.3688(−4.15%) | 0.2477(−6.35%) | 2.3555(−5.22%) | 0.2494(−6.50%) |
|  | **Ours** | **2.3517(−4.84%)** | **0.2469(−6.65%)** | **2.3621(−4.96%)** | **0.2495(−6.48%)** |
| **VOLE-check** | SDitH‑v3 | 0.1342 | 0.1368 | 0.1392 | 0.1418 |
|  | w/⁠o §4.6 | 0.1123(−16.32%) | 0.1145(−16.28%) | 0.1159(−16.76%) | 0.1181(−16.69%) |
|  | **Ours** | **0.1122(−16.42%)** | **0.1144(−16.35%)** | **0.1159(−16.74%)** | **0.1180(−16.77%)** |
| **H-expansion&folding** | SDitH‑v3 | 0.1404 | 0.1402 | 0.1403 | 0.1401 |
|  | w/⁠o §4.6 | 0.2324(+65.52%) | 0.2324(+65.72%) | 0.2324(+65.60%) | 0.2324(+65.86%) |
|  | **Ours** | **0.2333(+66.16%)** | **0.2331(+66.21%)** | **0.2332(+66.17%)** | **0.2331(+66.36%)** |
| **Constraints&proof** | SDitH‑v3 | 0.1452 | 0.1451 | 0.0672 | 0.0672 |
|  | w/⁠o §4.6 | 0.5382(+270.57%) | 0.5378(+270.71%) | 0.2096(+211.77%) | 0.2088(+210.53%) |
|  | **Ours** | **0.1437(−1.04%)** | **0.1408(−2.95%)** | **0.0706(+4.97%)** | **0.0703(+4.64%)** |
| **Grinding&opening** | SDitH‑v3 | 0.3462 | 0.0200 | 0.0016 | 0.0017 |
|  | w/⁠o §4.6 | 0.3511(+1.41%) | 0.0204(+2.15%) | 0.0016(+1.24%) | 0.0017(+0.61%) |
|  | **Ours** | **0.3540(+2.24%)** | **0.0198(−0.56%)** | **0.0016(−0.17%)** | **0.0017(+0.85%)** |
| **Total** | SDitH‑v3 | 3.2373 | 0.7065 | 2.8337 | 0.6176 |
|  | w/⁠o §4.6 | 3.6028(+11.29%) | 1.1527(+63.16%) | 2.9149(+2.87%) | 0.8104(+31.22%) |
|  | **Ours** | **3.1949(−1.31%)** | **0.7550(+6.87%)** | **2.7833(−1.78%)** | **0.6726(+8.91%)** |

#### L3

| Stage | Scheme | Sign short (ms) | Sign fast (ms) | Verify short (ms) | Verify fast (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **VOLE-generation** | SDitH‑v3 | 9.5768 | 1.0449 | 9.5842 | 1.0461 |
|  | w/⁠o §4.6 | 9.2190(−3.74%) | 1.0026(−4.05%) | 9.2547(−3.44%) | 1.0023(−4.19%) |
|  | **Ours** | **9.2512(−3.40%)** | **1.0024(−4.07%)** | **9.4037(−1.88%)** | **1.0020(−4.22%)** |
| **VOLE-check** | SDitH‑v3 | 0.3377 | 0.3449 | 0.3469 | 0.3541 |
|  | w/⁠o §4.6 | 0.2857(−15.40%) | 0.2910(−15.63%) | 0.2946(−15.08%) | 0.2999(−15.30%) |
|  | **Ours** | **0.2855(−15.44%)** | **0.2910(−15.61%)** | **0.2944(−15.13%)** | **0.2999(−15.30%)** |
| **H-expansion&folding** | SDitH‑v3 | 0.9150 | 0.9155 | 0.9151 | 0.9154 |
|  | w/⁠o §4.6 | 0.9906(+8.26%) | 0.9908(+8.23%) | 0.9906(+8.25%) | 0.9906(+8.22%) |
|  | **Ours** | **0.9909(+8.30%)** | **0.9917(+8.32%)** | **0.9903(+8.22%)** | **0.9910(+8.26%)** |
| **Constraints&proof** | SDitH‑v3 | 0.3476 | 0.3476 | 0.1770 | 0.1772 |
|  | w/⁠o §4.6 | 2.3792(+584.52%) | 2.3750(+583.18%) | 0.8448(+377.38%) | 0.8485(+378.94%) |
|  | **Ours** | **0.5541(+59.43%)** | **0.5536(+59.24%)** | **0.4129(+133.31%)** | **0.4127(+132.94%)** |
| **Grinding&opening** | SDitH‑v3 | 0.1146 | 0.0516 | 0.0026 | 0.0028 |
|  | w/⁠o §4.6 | 0.1108(−3.31%) | 0.0526(+1.88%) | 0.0026(+0.40%) | 0.0027(−0.50%) |
|  | **Ours** | **0.1118(−2.44%)** | **0.0530(+2.66%)** | **0.0026(−0.09%)** | **0.0027(−0.70%)** |
| **Total** | SDitH‑v3 | 11.2916 | 2.7045 | 11.0258 | 2.4955 |
|  | w/⁠o §4.6 | 12.9852(+15.00%) | 4.7119(+74.23%) | 11.3872(+3.28%) | 3.1441(+25.99%) |
|  | **Ours** | **11.1936(−0.87%)** | **2.8917(+6.92%)** | **11.1038(+0.71%)** | **2.7083(+8.53%)** |

#### L5

| Stage | Scheme | Sign short (ms) | Sign fast (ms) | Verify short (ms) | Verify fast (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| **VOLE-generation** | SDitH‑v3 | 15.2053 | 1.5206 | 15.2111 | 1.5194 |
|  | w/⁠o §4.6 | 14.2741(−6.12%) | 1.4131(−7.07%) | 14.2621(−6.24%) | 1.4120(−7.07%) |
|  | **Ours** | **14.2578(−6.23%)** | **1.4088(−7.35%)** | **14.2723(−6.17%)** | **1.4107(−7.15%)** |
| **VOLE-check** | SDitH‑v3 | 0.5757 | 0.5867 | 0.5872 | 0.5986 |
|  | w/⁠o §4.6 | 0.4807(−16.50%) | 0.4903(−16.44%) | 0.4923(−16.17%) | 0.5021(−16.12%) |
|  | **Ours** | **0.4812(−16.42%)** | **0.4904(−16.41%)** | **0.4929(−16.05%)** | **0.5024(−16.07%)** |
| **H-expansion&folding** | SDitH‑v3 | 1.4260 | 1.4264 | 1.4257 | 1.4255 |
|  | w/⁠o §4.6 | 1.6239(+13.87%) | 1.6252(+13.94%) | 1.6236(+13.89%) | 1.6238(+13.91%) |
|  | **Ours** | **1.6264(+14.05%)** | **1.6207(+13.62%)** | **1.6257(+14.03%)** | **1.6218(+13.77%)** |
| **Constraints&proof** | SDitH‑v3 | 0.5520 | 0.5525 | 0.3231 | 0.3231 |
|  | w/⁠o §4.6 | 3.3239(+502.13%) | 3.3215(+501.22%) | 1.2706(+293.24%) | 1.2539(+288.10%) |
|  | **Ours** | **0.9261(+67.77%)** | **0.9428(+70.66%)** | **0.6168(+90.91%)** | **0.6169(+90.93%)** |
| **Grinding&opening** | SDitH‑v3 | 0.0564 | 0.0783 | 0.0031 | 0.0033 |
|  | w/⁠o §4.6 | 0.0524(−7.11%) | 0.0784(+0.15%) | 0.0030(−1.24%) | 0.0033(−0.66%) |
|  | **Ours** | **0.0523(−7.32%)** | **0.0789(+0.70%)** | **0.0030(−0.60%)** | **0.0033(−0.26%)** |
| **Total** | SDitH‑v3 | 17.8155 | 4.1645 | 17.5501 | 3.8699 |
|  | w/⁠o §4.6 | 19.7549(+10.89%) | 6.9285(+66.37%) | 17.6516(+0.58%) | 4.7951(+23.91%) |
|  | **Ours** | **17.3437(−2.65%)** | **4.5417(+9.06%)** | **17.0109(−3.07%)** | **4.1551(+7.37%)** |
