@echo off
rem CloudSitrep runner for Windows (Linux and CloudShell: run.sh). Python 3.10 or newer.
rem
rem   run.cmd                    interactive menu (with no console, e.g. a scheduled task: a full scan)
rem   run.cmd scan               full scan: every service, every enabled region, Excel + HTML + CSV, zipped
rem   run.cmd preflight          can this machine reach every AWS endpoint? (no internet, VPC endpoints)
rem   run.cmd -r us-east-1 -s patching,ec2_instances     any "cloudsitrep scan" options
rem   run.cmd update [--check]     check GitHub for a newer release and update this copy (asks first)
rem   run.cmd list, run.cmd policy, run.cmd verify, run.cmd help
rem
rem Exit codes: 0 complete, 3 partial, 4 failed, 2 usage error, 5 integrity check failed,
rem 10 (update --check) a newer release exists.
rem Nothing is downloaded or installed, except by update and only when you run it: boto3 and openpyxl are in this folder. Reports go to
rem %USERPROFILE%\cloudsitrep-output (set CLOUDSITREP_OUTPUT_ROOT to change it). Works from
rem cmd.exe and PowerShell (.\run.cmd) and is not affected by PowerShell execution policy.
rem The Python version and every file of this folder are checked by launch.py before anything runs.
setlocal EnableExtensions
rem cmd.exe looks in the current folder before PATH, so a python.exe or py.exe planted there would run before
rem launch.py can check anything. This switch (Windows 8+) turns that lookup off for this script.
set "NoDefaultCurrentDirectoryInExePath=1"
set "HERE=%~dp0"

rem Python: %PYTHON% if set, else the py launcher (newest 3.x), else python or python3 on PATH.
if defined PYTHON goto use_env
py -3 -I -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto use_py
python -I -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto use_python
python3 -I -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 goto use_python3
echo CloudSitrep needs Python 3.10 or newer. Install it from python.org or your organizations 1>&2
echo software center, or set PYTHON to the full path of python.exe. 1>&2
exit /b 1

                                                                                                                                                                                                                                                                                                                                                            exit /b %ERRORLEVEL%

:use_env
"%PYTHON%" -I -B -X utf8 "%HERE%launch.py" %* & call exit /b %%ERRORLEVEL%%
exit /b %ERRORLEVEL%
:use_py
py -3 -I -B -X utf8 "%HERE%launch.py" %* & call exit /b %%ERRORLEVEL%%
exit /b %ERRORLEVEL%
:use_python
python -I -B -X utf8 "%HERE%launch.py" %* & call exit /b %%ERRORLEVEL%%
exit /b %ERRORLEVEL%
:use_python3
python3 -I -B -X utf8 "%HERE%launch.py" %* & call exit /b %%ERRORLEVEL%%
exit /b %ERRORLEVEL%
rem An update replaces this file while cmd.exe is running it, and cmd.exe then reads on at the same byte
rem position in the new one. So each launch line above also exits, with launch.py's exit code (a plain
rem "exit /b" there loses it when another program starts run.cmd). 0.36.0 still reads on: the long run of
rem spaces covers every position it can land on, so that it finds an exit. Keep those spaces.
