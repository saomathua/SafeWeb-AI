param(
    [ValidateSet('test','api','ui','experiment','edge','rc2','rc3','slices','rc4','external','smoke','docker')]
    [string]$Task = 'test',
    [string]$PythonPath
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$oldPath = $env:PYTHONPATH
Push-Location $root
try {
    if (-not $PythonPath) {
        $PythonPath = Join-Path $root '.venv\Scripts\python.exe'
        $cfg = Get-Content .venv\pyvenv.cfg | Select-String '^home = ' | Select-Object -First 1
        if ($cfg -and -not (Test-Path (Join-Path ($cfg.Line.Substring(7)) 'python.exe') -ErrorAction SilentlyContinue)) {
            $PythonPath = Join-Path $HOME '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
        }
    }
    if (-not (Test-Path $PythonPath)) { throw 'Provide a Python 3.12 executable with -PythonPath.' }
    $env:PYTHONPATH = (Resolve-Path .venv\Lib\site-packages).Path
    & $PythonPath -S -c "import sys; sys.exit(0 if sys.version_info[:2]==(3,12) else 1)"
    if ($LASTEXITCODE) { throw 'Python 3.12 required.' }
    switch ($Task) {
        rc4 { & $PythonPath -m src.models.rc4 }
        external { & $PythonPath -m src.models.rc4_external }
        smoke { & $PythonPath scripts/smoke.py --local }
        docker { & $PythonPath scripts/check_docker.py }
        test { & $PythonPath -m pytest -q -p no:cacheprovider --basetemp="$env:TEMP\safeweb-$([guid]::NewGuid())" }
        api { & $PythonPath -m uvicorn api.main:app --host 127.0.0.1 --port 8000 }
        ui { & $PythonPath -m streamlit run frontend/app.py --server.address=127.0.0.1 }
        experiment { & $PythonPath -m src.models.challenger }
        edge { & $PythonPath -m src.data.edgephish }
        rc2 { & $PythonPath -m src.models.compare_four }
        rc3 { & $PythonPath -m src.models.multisource }
        slices { & $PythonPath -m src.models.edge_slices }
    }
    if ($LASTEXITCODE) { throw "SafeWeb task failed ($LASTEXITCODE)." }
} finally {
    $env:PYTHONPATH = $oldPath
    Pop-Location
}
