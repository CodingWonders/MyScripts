@ECHO OFF

NET SESSION >NUL 2>&1
IF %ERRORLEVEL% GTR 0 (
	ECHO This script requires administrator privileges.
	PAUSE > NUL
	EXIT /B 1
)

NET STOP wuauserv
NET STOP BITS

DEL "%WINDIR%\SoftwareDistribution\Download" /F /S /Q

NET START BITS
BITSADMIN /RESET /ALLUSERS

NET START wuauserv
IF EXIST "%WINDIR%\system32\usoclient.exe" (
    usoclient startinteractivescan
    start ms-settings:windowsupdate
) ELSE (
    wuauclt /detectnow
    shutdown /r /t 60
    ECHO The system will restart in a minute.
    pause > nul
)