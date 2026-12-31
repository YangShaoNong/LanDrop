@echo off
setlocal
chcp 65001 >nul
echo 仅诊断：此脚本保留旧文件名，不添加、删除或修改任何防火墙规则。
echo 默认端口为 TCP 8765、UDP 8766；如已更改，以实际设置为准。
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Get-NetConnectionProfile | Select-Object NetworkCategory; Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction | Format-Table; Get-NetTCPConnection -LocalPort 8765 -State Listen -ErrorAction SilentlyContinue | Select-Object LocalPort,State | Format-Table; Get-NetUDPEndpoint -LocalPort 8766 -ErrorAction SilentlyContinue | Select-Object LocalPort | Format-Table"
echo 未列出端口不代表被防火墙拦截。请确认程序已启动、网络可信且设备在同一局域网。
pause
