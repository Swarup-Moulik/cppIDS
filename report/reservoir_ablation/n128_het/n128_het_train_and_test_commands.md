# `n128_het` — Build, Train & Test Commands

Configuration: **128 hidden neurons (`N=128`), Heterogeneous Multi-Timescale (default, no `-Homogeneous` flag), No GUI (`-NoGui`)**, SNN Core + R-STDP Readout only (no Logistic Regression).

## Setup & Build (Run from `cppIDS\`)

Create the report folders, compile `eval_harness.exe` for `N=128` Heterogeneous, and switch into `build\`:

```powershell
New-Item -ItemType Directory -Force -Path `
  "report\reservoir_ablation\n128_het\train", `
  "report\reservoir_ablation\n128_het\test\core_snn", `
  "report\reservoir_ablation\n128_het\test\r_stdp" | Out-Null

.\build.ps1 128 -NoGui -Target eval_harness

cd build
Remove-Item mokshaids_alerts_*.json -ErrorAction SilentlyContinue
```

> **Verify Build Output:** Confirm CMake prints `SNN_RESERVOIR_SIZE = 128` and `SNN_HETEROGENEOUS_RESERVOIR = 1`, and that `eval_harness` opens with `[CONFIG] Reservoir Size: N=128 | Topology: Heterogeneous Multi-Timescale`.

*(All commands below assume your working directory is **`cppIDS\build\`** and all three `.pcap` files are located one level up in `cppIDS\`.)*

## Train

### 1) Core SNN — Wednesday Baseline

```powershell
.\eval_harness --train wednesday_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\train\wed_core.txt
```

### 2) R-STDP Readout — Wednesday

```powershell
.\eval_harness --base-model wednesday_model_het_n128.bin --train-snn-readout wednesday_readout_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\train\wed_rstdp.txt
```

### 3) Core SNN — Combined Baseline (Wednesday + Thursday Afternoon)

```powershell
.\eval_harness --train combined_model_het_n128.bin `
  --attackers 172.16.0.1,192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\train\comb_core.txt
```

### 4) R-STDP Readout — Combined (Wednesday + Thursday Afternoon)

```powershell
.\eval_harness --base-model combined_model_het_n128.bin --train-snn-readout combined_readout_het_n128.bin `
  --attackers 172.16.0.1,192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\train\comb_rstdp.txt
```

**Sanity Check (Optional):** Verify `.bin` sizes before testing (`*_model_het_n128.bin` = **3,072 bytes**, `*_readout_het_n128.bin` = **512 bytes**):

```powershell
Get-Item *_het_n128.bin | Select-Object Name, Length
```

## Test

### Core SNN — Unsupervised Online STDP (No Flags)

#### 1) Unsupervised — Wednesday

```powershell
.\eval_harness --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\unsup_wed.txt
```

#### 2) Unsupervised — Thursday Afternoon

```powershell
.\eval_harness --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\unsup_thu_aft.txt
```

#### 3) Unsupervised — Thursday Morning

```powershell
.\eval_harness --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\unsup_thu_morn.txt
```

### Core SNN — Frozen Test (Wednesday Weights)

#### 4) Test (Wednesday Weights) — Wednesday

```powershell
.\eval_harness --test wednesday_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_wed_on_wed.txt
```

#### 5) Test (Wednesday Weights) — Thursday Afternoon (Zero-Shot Cross-Day)

```powershell
.\eval_harness --test wednesday_model_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_wed_on_thu_aft.txt
```

#### 6) Test (Wednesday Weights) — Thursday Morning

```powershell
.\eval_harness --test wednesday_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_wed_on_thu_morn.txt
```

### Core SNN — Online Transfer (Wednesday Weights)

#### 7) Transfer (Wednesday Weights) — Wednesday

```powershell
.\eval_harness --transfer wednesday_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_wed_on_wed.txt
```

#### 8) Transfer (Wednesday Weights) — Thursday Afternoon

```powershell
.\eval_harness --transfer wednesday_model_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_wed_on_thu_aft.txt
```

#### 9) Transfer (Wednesday Weights) — Thursday Morning

```powershell
.\eval_harness --transfer wednesday_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_wed_on_thu_morn.txt
```

### Core SNN — Frozen Test (Combined Weights)

#### 10) Test (Combined Weights) — Wednesday

```powershell
.\eval_harness --test combined_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_comb_on_wed.txt
```

#### 11) Test (Combined Weights) — Thursday Afternoon

```powershell
.\eval_harness --test combined_model_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_comb_on_thu_aft.txt
```

#### 12) Test (Combined Weights) — Thursday Morning

```powershell
.\eval_harness --test combined_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\test_comb_on_thu_morn.txt
```

### Core SNN — Online Transfer (Combined Weights)

#### 13) Transfer (Combined Weights) — Wednesday

```powershell
.\eval_harness --transfer combined_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_comb_on_wed.txt
```

#### 14) Transfer (Combined Weights) — Thursday Afternoon

```powershell
.\eval_harness --transfer combined_model_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_comb_on_thu_aft.txt
```

#### 15) Transfer (Combined Weights) — Thursday Morning

```powershell
.\eval_harness --transfer combined_model_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\core_snn\transfer_comb_on_thu_morn.txt
```

### SNN + R-STDP Readout — Frozen Test (Wednesday Weights)

#### 16) R-STDP (Wednesday Weights) — Wednesday

```powershell
.\eval_harness --base-model wednesday_model_het_n128.bin --test-snn-readout wednesday_readout_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_wed_on_wed.txt
```

#### 17) R-STDP (Wednesday Weights) — Thursday Afternoon

```powershell
.\eval_harness --base-model wednesday_model_het_n128.bin --test-snn-readout wednesday_readout_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_wed_on_thu_aft.txt
```

#### 18) R-STDP (Wednesday Weights) — Thursday Morning

```powershell
.\eval_harness --base-model wednesday_model_het_n128.bin --test-snn-readout wednesday_readout_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_wed_on_thu_morn.txt
```

### SNN + R-STDP Readout — Frozen Test (Combined Weights)

#### 19) R-STDP (Combined Weights) — Wednesday

```powershell
.\eval_harness --base-model combined_model_het_n128.bin --test-snn-readout combined_readout_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_comb_on_wed.txt
```

#### 20) R-STDP (Combined Weights) — Thursday Afternoon

```powershell
.\eval_harness --base-model combined_model_het_n128.bin --test-snn-readout combined_readout_het_n128.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_comb_on_thu_aft.txt
```

#### 21) R-STDP (Combined Weights) — Thursday Morning

```powershell
.\eval_harness --base-model combined_model_het_n128.bin --test-snn-readout combined_readout_het_n128.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap |
  Tee-Object ..\report\reservoir_ablation\n128_het\test\r_stdp\test_comb_on_thu_morn.txt
```

## Bundle All `n128_het` Reports Into One File (Optional)

Run this from `cppIDS\build\` after all 25 commands finish to package every log (minus the packet progress lines) into a single compact file:

```powershell
Get-ChildItem ..\report\reservoir_ablation\n128_het -Recurse -Filter *.txt | ForEach-Object {
    "===== $($_.FullName) ====="
    Get-Content $_.FullName | Where-Object { $_ -notmatch '^\[BENCHMARK\] Packets processed:' }
} | Set-Content ..\report\reservoir_ablation\n128_het\n128_het_bundle.txt
```
