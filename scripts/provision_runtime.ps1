# Provision backend/runtime/ - a self-contained embeddable Python with the
# backend's dependencies installed. Runs identically on a dev machine and in
# CI. Necessary because python venvs are NOT relocatable: a venv hard-codes
# the absolute path of the interpreter it was created from, so a venv bundled
# into an installer only ever works on the machine that built it. The
# embeddable distro is python.org's supported redistribution mechanism.
#
# Output layout (gitignored, bundled by electron-builder via '**/*'):
#   backend/runtime/python.exe         embeddable interpreter
#   backend/runtime/Lib/site-packages  pip-installed deps
#   backend/runtime/python312._pth     rewritten: adds ../../ so `backend`
#                                      is importable when launched with cwd
#                                      at the app root, plus site-packages
param([switch]$Force)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$rt = Join-Path $root 'backend\runtime'

if ((Test-Path (Join-Path $rt 'python.exe')) -and -not $Force) {
    Write-Output "runtime already provisioned - use -Force to rebuild"
    exit 0
}

$pyVer = '3.12.10'
$pySha = '4ACBED6DD1C744B0376E3B1CF57CE906F9DC9E95E68824584C8099A63025A3C3'
$zip = Join-Path $env:TEMP 'pyembed.zip'

Write-Output "downloading python $pyVer embeddable distro to $zip ..."
# curl.exe over Invoke-WebRequest - IWR in Windows PowerShell 5.1 stalls on
# TLS negotiation in some environments and its progress stream slows large
# transfers; curl is bundled with Win10+ and neither.
& curl.exe -fsSL -o $zip "https://www.python.org/ftp/python/$pyVer/python-$pyVer-embed-amd64.zip"
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $zip)) { Write-Error "FATAL: python embed download failed (curl exit $LASTEXITCODE)"; exit 1 }
$got = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
Write-Output "hash: $got"
if ($got -ne $pySha) { Write-Error "FATAL: python embed hash mismatch - got $got"; exit 1 }

if (Test-Path $rt) { Remove-Item -Recurse -Force $rt }
New-Item -ItemType Directory -Force $rt | Out-Null
Expand-Archive -Path $zip -DestinationPath $rt
Remove-Item $zip -ErrorAction SilentlyContinue

# Rewire the ._pth: python.exe dir is backend/runtime, app root is two levels
# up - '..' entries make `import backend.main` resolvable when the process cwd
# is the app root. 'import site' enables Lib/site-packages for pip deps.
$pth = Get-ChildItem (Join-Path $rt 'python*._pth') | Select-Object -First 1
if (-not $pth) { Write-Error 'FATAL: no ._pth file in embeddable distro'; exit 1 }
@"
python312.zip
.
..\..
Lib\site-packages

# Uncomment to run site.main() automatically
import site
"@ | Set-Content -Path $pth.FullName -Encoding ascii

# pip is not shipped in the embeddable distro - bootstrap it, then install
# the backend's requirements into the runtime's own site-packages. --target is
# mandatory, not decorative: without it pip detects the machine's user-site
# and installs THERE instead of into the runtime — the runtime then ships
# empty while the smoke test passes on the contaminated machine it was built
# on (exactly the failure that shipped in build-110).
$getpip = Join-Path $env:TEMP 'get-pip.py'
Invoke-WebRequest -Uri 'https://bootstrap.pypa.io/get-pip.py' -OutFile $getpip
$py = Join-Path $rt 'python.exe'
$sp = Join-Path $rt 'Lib\site-packages'
New-Item -ItemType Directory -Force $sp | Out-Null
& $py $getpip --no-warn-script-location 2>&1 | Select-Object -Last 2
if ($LASTEXITCODE -ne 0) { Write-Error 'FATAL: pip bootstrap failed'; exit 1 }
& $py -m pip install --quiet --no-warn-script-location --target $sp -r (Join-Path $root 'backend\requirements.txt')
if ($LASTEXITCODE -ne 0) { Write-Error 'FATAL: pip install failed'; exit 1 }

# Smoke test under -I (isolated): no user-site, no PYTHONPATH, no machine
# contamination — if a dep isn't genuinely inside the runtime this fails,
# and we verify WHERE fastapi resolved from, not just that it imported.
$probe = & $py -I -c "import fastapi, uvicorn, pydantic; print('imports-ok', fastapi.__file__)" 2>&1
if ($probe -notmatch 'imports-ok') { Write-Error "FATAL: runtime smoke test failed: $probe"; exit 1 }
$spNorm = ($sp -replace '\\','\\') -replace '\.','\.'
if ($probe -notmatch [regex]::Escape($rt.Substring(3))) { Write-Error "FATAL: fastapi resolved outside the runtime: $probe"; exit 1 }

Write-Output "runtime provisioned at backend\runtime"
