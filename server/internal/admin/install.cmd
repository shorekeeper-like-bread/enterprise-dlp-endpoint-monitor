@echo off
rem Cài phần mềm giám sát lên máy công ty cấp cho nhân viên. Để cùng thư mục với dlp-agent.msi rồi bấm đúp.
rem Đẩy qua GPO hoặc Intune thì thêm /quiet để không dừng lại chờ bấm phím.
chcp 65001 >nul
setlocal DisableDelayedExpansion
title Cài phần mềm giám sát máy công ty
set "SYS=%SystemRoot%\System32"
set "MSI=%~dp0dlp-agent.msi"
set "LOG=%TEMP%\dlp-agent-install.log"
set "RC=1"

if not exist "%MSI%" (
  echo Không thấy dlp-agent.msi. Hãy để file đó cùng thư mục với file này rồi chạy lại.
  goto done
)
"%SYS%\fltmc.exe" >nul 2>&1
if not errorlevel 1 goto install
if /i "%~1"=="/quiet" (
  echo Cần chạy bằng quyền quản trị.
  goto done
)
echo Đang xin quyền quản trị, hãy chọn Yes ở hộp thoại của Windows.
rem Tự gọi cmd /s: để Windows mở thẳng file thì đường dẫn có "&" hoặc "(2)" bị cắt, cửa sổ tắt mà không cài gì.
set "SELF=%~f0"
"%SYS%\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$q=[string][char]34*2; Start-Process -Verb RunAs -FilePath $env:SYS\cmd.exe -ArgumentList ('/d /s /c '+$q+$env:SELF+$q)" 2>nul
if not errorlevel 1 exit /b 0
echo Chưa được cấp quyền quản trị nên chưa cài gì. Chạy lại file này rồi chọn Yes.
goto done

:install
echo Máy: %COMPUTERNAME%
echo Đang cài, thường mất dưới một phút...
start "" /wait "%SYS%\msiexec.exe" /i "%MSI%" /qn /norestart /l*v "%LOG%" {{.}}
set "RC=%errorlevel%"
if "%RC%"=="0" goto installed
if "%RC%"=="3010" goto installed
echo Cài không thành công, mã lỗi %RC%. Chi tiết: %LOG%
goto done

:installed
"%SYS%\sc.exe" query dlp-agentd | "%SYS%\find.exe" "RUNNING" >nul
if errorlevel 1 (
  echo Đã cài nhưng phần mềm chưa chạy. Khởi động lại máy rồi xem lại trên web quản lý.
) else (
  echo Đã cài xong. Máy này sẽ tự hiện trên web quản lý, ở mục Máy và nhân viên.
)
set "RC=0"

:done
if /i not "%~1"=="/quiet" pause
exit /b %RC%
