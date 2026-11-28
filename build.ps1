param(
    [ValidateRange(1, 1024)]
    [int]$ReservoirSize = 8,

    [switch]$Homogeneous,
    [switch]$NoGui,

    [ValidateSet("", "eval_harness", "cppids", "cppids_gui")]
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path "build")) {
    New-Item -ItemType Directory -Path "build" | Out-Null
}

$hetFlag = if ($Homogeneous) { "OFF" } else { "ON" }
$guiFlag = if ($NoGui) { "OFF" } else { "ON" }

if ($NoGui -and $Target -eq "cppids_gui") {
    Write-Host "Cannot build cppids_gui when -NoGui is set." -ForegroundColor Red
    exit 1
}

Push-Location "build"
try {
    Write-Host "[BUILD] ReservoirSize=$ReservoirSize | Heterogeneous=$hetFlag | GUI=$guiFlag" -ForegroundColor Cyan

    cmake -G Ninja `
            -DCMAKE_BUILD_TYPE=Release `
            -DCMAKE_C_COMPILER="C:/msys64/mingw64/bin/gcc.exe" `
            -DCMAKE_CXX_COMPILER="C:/msys64/mingw64/bin/g++.exe" `
            "-DSNN_RESERVOIR_SIZE=$ReservoirSize" `
            "-DSNN_HETEROGENEOUS_RESERVOIR=$hetFlag" `
            "-DBUILD_GUI=$guiFlag" `
            ..

    if ($LASTEXITCODE -ne 0) {
        Write-Host "CMake configuration failed!" -ForegroundColor Red
        exit $LASTEXITCODE
    }

    if ($Target -ne "") {
        ninja $Target
    } else {
        ninja
    }

    if ($LASTEXITCODE -ne 0) {
        Write-Host "Ninja build failed!" -ForegroundColor Red
        exit $LASTEXITCODE
    }

    if ($Target -ne "") {
        Write-Host "Build complete. Executable located at ./build/$Target.exe" -ForegroundColor Green
    } else {
        Write-Host "Build complete. Executables located in ./build/" -ForegroundColor Green
    }
}
finally {
    Pop-Location
}
