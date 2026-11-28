# cppIDS Reservoir Scaling & Terminal Usage Guide

This guide covers building, training, verifying, and benchmarking `cppIDS` across reservoir sizes $N \in \{8, 16, 32, 64, 128\}$ using the updated `build.ps1` script and `eval_harness`.

---

## 1. Building with `build.ps1`

Run all build commands from the **project root directory (`cppIDS\`)**.

### Parameters

| Parameter                       | Type              | Default               | Description                                                              |
| :------------------------------ | :---------------- | :-------------------- | :----------------------------------------------------------------------- |
| `-ReservoirSize` _(positional)_ | `int` (`1..1024`) | `8`                   | Sets `SNN_RESERVOIR_SIZE` (hidden LIF neurons per flow).                 |
| `-Homogeneous`                  | `switch`          | Off _(Heterogeneous)_ | Sets `SNN_HETEROGENEOUS_RESERVOIR=OFF` for Phase A baseline ablations.   |
| `-NoGui`                        | `switch`          | Off _(GUI enabled)_   | Sets `BUILD_GUI=OFF` to skip GLFW/ImGui/OpenGL compilation.              |
| `-Target`                       | `string`          | `""` _(all enabled)_  | Builds a single Ninja target: `eval_harness`, `cppids`, or `cppids_gui`. |

### Common Build Commands

```powershell
# Fast ablation build (Phase B heterogeneous, no GUI, eval_harness only)
.\build.ps1 16 -NoGui -Target eval_harness
.\build.ps1 32 -NoGui -Target eval_harness
.\build.ps1 64 -NoGui -Target eval_harness
.\build.ps1 128 -NoGui -Target eval_harness

# Build both CLI daemon (cppids) and eval_harness without GUI
.\build.ps1 -ReservoirSize 64 -NoGui

# Phase A homogeneous baseline build for A/B comparison
.\build.ps1 32 -Homogeneous -NoGui -Target eval_harness

# Default full build (N=8, heterogeneous, with GUI)
.\build.ps1
```

> **Note on CMake Cache:** Re-running `.\build.ps1` with new flags cleanly updates `build/CMakeCache.txt` in place. You do **not** need to delete `build/` or move your `.pcap` files between reservoir sizes.

---

## 2. Single-Size Training & Testing Workflow

Run all `eval_harness` commands from the **`cppIDS\build\`** directory.  
Because `.bin` weight files are raw float arrays sized to $N$, **you must train and save separate `.bin` files for every reservoir size $N$**.

### Step A: Train Core Reservoir & R-STDP Readout (Example: $N = 16$)

```powershell
# 1. Build N=16 from repo root, then enter build\
.\build.ps1 16 -NoGui -Target eval_harness
cd build

# 2. Train Combined Core Reservoir (Wednesday + Thursday Afternoon)
.\eval_harness --train combined_model_het_n16.bin `
  --attackers 172.16.0.1,192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap

# 3. Train Combined R-STDP Spiking Readout (Frozen Combined Base Model)
.\eval_harness --base-model combined_model_het_n16.bin --train-snn-readout combined_readout_het_n16.bin `
  --attackers 172.16.0.1,192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap

# 4. (Optional) Train Wednesday-Only Core Reservoir for Cross-Day Zero-Shot Check
.\eval_harness --train wednesday_model_het_n16.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap
```

### Step B: Evaluate Frozen Models

```powershell
# --- Core SNN + Heuristic Classifier (Combined Weights) ---
.\eval_harness --test combined_model_het_n16.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap

.\eval_harness --test combined_model_het_n16.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap

.\eval_harness --test combined_model_het_n16.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  ..\Thursday-Morning-WebAttacks.pcap

# --- SNN + R-STDP Readout (Combined Weights) ---
.\eval_harness --base-model combined_model_het_n16.bin --test-snn-readout combined_readout_het_n16.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
  ..\Wednesday-workingHours.pcap

.\eval_harness --base-model combined_model_het_n16.bin --test-snn-readout combined_readout_het_n16.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap

.\eval_harness --base-model combined_model_het_n16.bin --test-snn-readout combined_readout_het_n16.bin `
  --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
  Thursday-Morning-WebAttacks.pcap

# --- Unsupervised Online STDP (No Flags) ---
.\eval_harness --attackers 172.16.0.1,172.168.0.11 --victims 192.168.10.50,192.168.10.51 --ports 80,443,444 `
  ..\Wednesday-workingHours.pcap

# --- Cross-Day Zero-Shot Generalization (Wednesday Weights -> Thursday Afternoon) ---
.\eval_harness --test wednesday_model_het_n16.bin `
  --attackers 192.168.10.8 `
  --victims 192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50 `
  ..\Thursday-Afternoon-Infiltration.pcap
```

_(Note: For the unsupervised Wednesday run above, double-check the attacker IP is `172.16.0.1,172.16.0.11` to match your baseline script.)_

---

## 3. Automated Multi-Size Ablation Sweep

Run this PowerShell block from the **project root (`cppIDS\`)** to build, train, test, and save full console logs for every reservoir size $N \in \{8, 16, 32, 64, 128\}$.

```powershell
$VictimsAll = "192.168.10.5,192.168.10.9,192.168.10.12,192.168.10.14,192.168.10.15,192.168.10.16,192.168.10.17,192.168.10.19,192.168.10.25,192.168.10.50"
$LogDir = "ablation_logs_het"

if (-not (Test-Path $LogDir)) {
    New-Item -ItemType Directory -Path $LogDir | Out-Null
}

foreach ($N in 8, 16, 32, 64, 128) {
    Write-Host "`n================ BUILDING & RUNNING N=$N (HETEROGENEOUS) ================" -ForegroundColor Cyan

    .\build.ps1 $N -NoGui -Target eval_harness
    if ($LASTEXITCODE -ne 0) { break }

    Push-Location "build"
    try {
        $coreBin = "combined_model_het_n$N.bin"
        $roBin   = "combined_readout_het_n$N.bin"
        $wedBin  = "wednesday_model_het_n$N.bin"

        # 1. Train Combined Core + Combined R-STDP Readout
        .\eval_harness --train $coreBin `
            --attackers 172.16.0.1,192.168.10.8 --victims $VictimsAll `
            ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap |
            Tee-Object "..\$LogDir\train_core_n$N.txt"

        .\eval_harness --base-model $coreBin --train-snn-readout $roBin `
            --attackers 172.16.0.1,192.168.10.8 --victims $VictimsAll `
            ..\Wednesday-workingHours.pcap ..\Thursday-Afternoon-Infiltration.pcap |
            Tee-Object "..\$LogDir\train_readout_n$N.txt"

        # 2. Train Wednesday-Only Core (Zero-Shot Check)
        .\eval_harness --train $wedBin `
            --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
            ..\Wednesday-workingHours.pcap |
            Tee-Object "..\$LogDir\train_wed_n$N.txt"

        # 3. Test Heuristic (Combined Weights)
        .\eval_harness --test $coreBin `
            --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
            ..\Wednesday-workingHours.pcap |
            Tee-Object "..\$LogDir\heur_wed_n$N.txt"

        .\eval_harness --test $coreBin `
            --attackers 192.168.10.8 --victims $VictimsAll `
            ..\Thursday-Afternoon-Infiltration.pcap |
            Tee-Object "..\$LogDir\heur_thu_aft_n$N.txt"

        # 4. Test Cross-Day Zero-Shot (Wednesday Weights -> Thursday Afternoon)
        .\eval_harness --test $wedBin `
            --attackers 192.168.10.8 --victims $VictimsAll `
            ..\Thursday-Afternoon-Infiltration.pcap |
            Tee-Object "..\$LogDir\zeroshot_thu_aft_n$N.txt"

        # 5. Test R-STDP Readout (Combined Weights)
        .\eval_harness --base-model $coreBin --test-snn-readout $roBin `
            --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80,443 `
            ..\Wednesday-workingHours.pcap |
            Tee-Object "..\$LogDir\ro_wed_n$N.txt"

        .\eval_harness --base-model $coreBin --test-snn-readout $roBin `
            --attackers 192.168.10.8 --victims $VictimsAll `
            ..\Thursday-Afternoon-Infiltration.pcap |
            Tee-Object "..\$LogDir\ro_thu_aft_n$N.txt"

        .\eval_harness --base-model $coreBin --test-snn-readout $roBin `
            --attackers 172.16.0.1 --victims 192.168.10.50 --ports 80 `
            ..\Thursday-Morning-WebAttacks.pcap |
            Tee-Object "..\$LogDir\ro_thu_morn_n$N.txt"
    }
    finally {
        Pop-Location
    }
}
```

### Running the Phase A (Homogeneous) Comparison

To benchmark the homogeneous baseline at any size (e.g., $N = 32$ or $N = 64$), pass `-Homogeneous` to `build.ps1` and save `.bin` files with a `_hom_` tag so they never collide with heterogeneous weights:

```powershell
.\build.ps1 32 -Homogeneous -NoGui -Target eval_harness
```

---

## 4. Verification & Sanity Checks

### Expected `.bin` File Sizes

Verify exported model sizes in `build\` with `Get-Item *.bin | Select-Object Name, Length`.  
Core models store $6 \times N$ `float` values ($24 N$ bytes); readout models store $N$ `float` values ($4 N$ bytes):

| Reservoir Size ($N$) | Core Model `.bin` (bytes) | R-STDP Readout `.bin` (bytes) |
| :------------------- | :------------------------ | :---------------------------- |
| **8**                | 192                       | 32                            |
| **16**               | 384                       | 64                            |
| **32**               | 768                       | 128                           |
| **64**               | 1,536                     | 256                           |
| **128**              | 3,072                     | 512                           |

### What to Check in Console Output

1. **Startup Banner:** Confirm `[CONFIG] Reservoir Size: N=<size> | Topology: Heterogeneous Multi-Timescale` matches your intended build.
2. **Core Weight Diversity (`[SNN EXPORT]`):** Confirm each channel shows a healthy spread between `min` and `max` weights (indicating per-neuron specialization rather than identical clones).
3. **Readout Weight Diversity (`[SNN READOUT EXPORT]`):** Confirm weights are spread across `[W_MIN, W_MAX]` rather than all pinned to the floor or ceiling.

---

## 5. Quick Troubleshooting

- **`[SNN LOAD] Error: Size mismatch ...` or `[SNN READOUT LOAD] Error: Size mismatch ...`**  
  You passed a `.bin` file trained for a different $N$ than the currently compiled `eval_harness.exe`. Rebuild with the matching `.\build.ps1 <N> ...` or retrain fresh `.bin` files for the current $N$.
- **`Cannot build cppids_gui when -NoGui is set.`**  
  Remove `-NoGui` if you want to compile `cppids_gui`.
- **PCAP file not found (`Could not open dataset file`)**  
  Confirm your shell is inside `cppIDS\build\` when running `.\eval_harness`, and verify whether `Thursday-*.pcap` files are in `build\` or in the parent `cppIDS\` directory (prepend `..\` if they live in the repo root).
