@echo off
setlocal EnableExtensions

set "SRC_DIR=%~dp0"
set "SRC_EFI=%SRC_DIR%uefi-boot.efi"
set "SRC_HVA=%SRC_DIR%hyperv-attachment.dll"
set "BOOT_DIR=Z:\EFI\Microsoft\Boot"
set "DST_EFI=%BOOT_DIR%\bootmgfw.efi"
set "DST_ORIG=%BOOT_DIR%\bootmgfw.original.efi"
set "DST_HVA=%BOOT_DIR%\hyperv-attachment.dll"

if not exist "%SRC_EFI%" (
    echo [error] missing "%SRC_EFI%"
    echo [error] run this script from the repository root that contains uefi-boot.efi and hyperv-attachment.dll
    goto done
)
if not exist "%SRC_HVA%" (
    echo [error] missing "%SRC_HVA%"
    echo [error] run this script from the repository root that contains uefi-boot.efi and hyperv-attachment.dll
    goto done
)

mountvol Z: /S >nul 2>&1
if not exist "%BOOT_DIR%\" (
    echo [error] EFI boot directory not available at "%BOOT_DIR%"
    goto done
)

if exist "%DST_ORIG%" goto have_original

if not exist "%DST_EFI%" (
    echo [error] neither "%DST_EFI%" nor "%DST_ORIG%" exists
    goto done
)

echo [1/4] saving original bootmgfw.efi
attrib -s -h -r "%DST_EFI%" >nul 2>&1
copy /Y /B "%DST_EFI%" "%DST_ORIG%" >nul
if errorlevel 1 (
    echo [error] failed to save "%DST_ORIG%"
    goto done
)
fc /B "%DST_EFI%" "%DST_ORIG%" >nul
if errorlevel 1 (
    echo [error] backup verification failed for "%DST_ORIG%"
    del /F /Q "%DST_ORIG%" >nul 2>&1
    goto done
)
goto install

:have_original
echo [1/4] original bootmgfw backup already present

:install
if exist "%DST_EFI%" attrib -s -h -r "%DST_EFI%" >nul 2>&1
echo [2/4] installing uefi-boot.efi as bootmgfw.efi
copy /Y /B "%SRC_EFI%" "%DST_EFI%" >nul
if errorlevel 1 goto install_failed
fc /B "%SRC_EFI%" "%DST_EFI%" >nul
if errorlevel 1 goto install_failed

echo [3/4] installing hyperv-attachment.dll
copy /Y /B "%SRC_HVA%" "%DST_HVA%" >nul
if errorlevel 1 goto hva_failed
fc /B "%SRC_HVA%" "%DST_HVA%" >nul
if errorlevel 1 goto hva_failed

echo [4/4] enabling hypervisor launch
bcdedit /set hypervisorlaunchtype auto
if errorlevel 1 echo [warn] bcdedit failed; hypervisorlaunchtype was not changed

echo hyper-reV will load at next boot
goto done

:hva_failed
del /F /Q "%DST_HVA%" >nul 2>&1
echo [error] failed to install or verify "%DST_HVA%"
goto rollback

:install_failed
echo [error] failed to install or verify "%DST_EFI%"
goto rollback

:rollback
if exist "%DST_ORIG%" (
    echo [rollback] restoring original bootmgfw.efi from backup
    attrib -s -h -r "%DST_EFI%" >nul 2>&1
    copy /Y /B "%DST_ORIG%" "%DST_EFI%" >nul
    if errorlevel 1 (
        echo [error] rollback copy failed; "%DST_ORIG%" is still intact
    ) else (
        attrib +s "%DST_EFI%" >nul 2>&1
        del /F /Q "%DST_ORIG%" >nul 2>&1
        del /F /Q "%DST_HVA%" >nul 2>&1
        echo [rollback] original bootmgfw.efi restored
    )
)

:done
echo.
echo State of "%BOOT_DIR%":
dir /a "%BOOT_DIR%\bootmgfw*.efi" "%DST_HVA%" 2>nul
endlocal
pause
