@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0.." || exit /b 1
for %%P in (python.exe) do set "PY=%%~$PATH:P"
if not defined PY for %%P in (py.exe) do set "PY=%%~$PATH:P"
if exist ".venv-win\Scripts\python.exe" set "PY=.venv-win\Scripts\python.exe"
if not defined PY goto :missing
"%PY%" -E -c "import sys, ssl, cryptography; from cryptography import x509; sys.exit(0 if sys.version_info >= (3,10) and ssl.HAS_TLSv1_3 and int(cryptography.__version__.split('.')[0]) >= 43 else 1)" || goto :missing
if not "%~1"=="" goto :cli
"%PY%" -E windows\windows_gui.py
goto :done
:cli
"%PY%" -E landrop.py %*
goto :done
:missing
echo [错误] 需要 Python 3.10+、TLS 1.3 和 cryptography 43+。请按打包指导准备独立环境。
popd
pause
exit /b 1
:done
set "RC=%errorlevel%"
popd
if not "%RC%"=="0" pause
exit /b %RC%
