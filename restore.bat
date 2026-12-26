@echo off
setlocal EnableExtensions

set "BOOT_DIR=Z:\EFI\Microsoft\Boot"
set "DST_EFI=%BOOT_DIR%\bootmgfw.efi"
set "DST_ORIG=%BOOT_DIR%\bootmgfw.original.efi"
set "DST_HVA=%BOOT_DIR%\hyperv-attachment.dll"

mountvol Z: /S >nul 2>&1
if not exist "%BOOT_DIR%\" (
    echo [error] EFI boot directory not available at "%BOOT_DIR%"
    goto done
)

if not exist "%DST_ORIG%" (
    echo Keine Original-Datei gefunden - hyper-reV scheint nicht installiert zu sein
    goto done
)

attrib -s -h -r "%DST_EFI%" >nul 2>&1
copy /Y /B "%DST_ORIG%" "%DST_EFI%" >nul
if errorlevel 1 (
    echo [error] failed to restore original bootmgfw.efi; backup left untouched
    goto done
)
fc /B "%DST_ORIG%" "%DST_EFI%" >nul
if errorlevel 1 (
    echo [error] restored bootmgfw.efi did not verify; backup left untouched
    goto done
)

attrib +s "%DST_EFI%" >nul 2>&1
del /F /Q "%DST_ORIG%" >nul 2>&1
del /F /Q "%DST_HVA%" >nul 2>&1
bcdedit /deletevalue hypervisorlaunchtype >nul 2>&1

echo hyper-reV wurde deinstalliert, Original-Bootloader wiederhergestellt

:done
echo.
echo State of "%BOOT_DIR%":
dir /a "%BOOT_DIR%\bootmgfw*.efi" "%DST_HVA%" 2>nul
endlocal
pause
