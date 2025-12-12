@echo off
REM Example usage script for the SYN scanner (Windows)

REM Get network interface (first Ethernet adapter)
for /f "tokens=*" %%i in ('powershell -Command "Get-NetAdapter -Physical | Where-Object {$_.Status -eq 'Up'} | Select-Object -First 1 -ExpandProperty Name"') do set INTERFACE=%%i

REM Get local IP
for /f "tokens=*" %%i in ('powershell -Command "(Get-NetIPAddress -InterfaceAlias '%INTERFACE%' -AddressFamily IPv4).IPAddress"') do set LOCAL_IP=%%i

REM Example target (change this)
set TARGET_IP=192.168.1.1

echo Interface: %INTERFACE%
echo Local IP: %LOCAL_IP%
echo Target IP: %TARGET_IP%
echo.
echo Running scanner...
echo.

REM Run as administrator
scanner.exe -i "%INTERFACE%" -t "%TARGET_IP%" -l "%LOCAL_IP%" -p 1 -P 1024 -w 100

pause

