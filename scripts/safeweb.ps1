param(
    [ValidateSet('test','smoke','docker','api','ui','experiment','edge','rc2','rc3','slices','rc4','external','rc5','rc10','rc11','ablation')]
    [string]$Task = 'test',
    [string]$PythonPath
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$oldPath = $env:PYTHONPATH
Push-Location $root
try {
    if ($Task -eq 'docker') {
        if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
            throw 'Docker CLI not found in PATH.'
        }
        & docker compose config --quiet
        if ($LASTEXITCODE) { throw "docker compose config failed ($LASTEXITCODE)." }
        & docker build --target test -t safeweb-tests .
        if ($LASTEXITCODE) { throw "docker build failed ($LASTEXITCODE)." }
        & docker run --rm --network none safeweb-tests
        if ($LASTEXITCODE) { throw "docker test run failed ($LASTEXITCODE)." }
        return
    }

    $venvPython = Join-Path $root '.venv\Scripts\python.exe'
    if (-not $PythonPath) {
        $PythonPath = $venvPython
    }
    if (-not (Test-Path $PythonPath)) {
        throw "Python 3.12 executable not found at '$PythonPath'. Create .venv or pass -PythonPath."
    }
    $usingVenv = (Resolve-Path $PythonPath).Path -ieq (Resolve-Path $venvPython -ErrorAction SilentlyContinue).Path
    if (-not $usingVenv -and (Test-Path (Join-Path $root '.venv\Lib\site-packages'))) {
        $env:PYTHONPATH = (Resolve-Path '.venv\Lib\site-packages').Path
    }
    & $PythonPath -c "import sys; sys.exit(0 if sys.version_info[:2]==(3,12) else 1)"
    if ($LASTEXITCODE) { throw 'Python 3.12 required.' }

    $basetemp = Join-Path $env:TEMP ("safeweb-" + [guid]::NewGuid())
    switch ($Task) {
        test       { & $PythonPath -m pytest -q -p no:cacheprovider --basetemp="$basetemp" }
        smoke      { & $PythonPath -m pytest -q tests/test_demo.py -p no:cacheprovider --basetemp="$basetemp" }
        api        { & $PythonPath -m uvicorn api.main:app --host 127.0.0.1 --port 8000 }
        ui         { & $PythonPath -m streamlit run frontend/app.py --server.address=127.0.0.1 --server.port 8501 }
        experiment { & $PythonPath -m src.models.challenger }
        edge       { & $PythonPath -m src.data.edgephish }
        rc2        { & $PythonPath -m src.models.compare_four }
        rc3        { & $PythonPath -m src.models.multisource }
        slices     { & $PythonPath -m src.models.edge_slices }
        rc4        { & $PythonPath -m src.models.rc4 }
        external   { & $PythonPath -m src.models.rc4_external }
        rc5        { & $PythonPath -m src.models.rc5 }
        rc10       { & $PythonPath -m src.models.rc10 }
        rc11       { & $PythonPath -m src.models.rc11 }
        ablation   { & $PythonPath -m src.models.rc11_ablation }
    }
    if ($LASTEXITCODE) { throw "SafeWeb task '$Task' failed ($LASTEXITCODE)." }
} finally {
    $env:PYTHONPATH = $oldPath
    Pop-Location
}
