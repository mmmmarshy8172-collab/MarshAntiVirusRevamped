!macro customInstall
  ; NSIS is a per-machine x64 installer and is already elevated at this point.
  ; Fail closed if any required native payload or built-in Windows PowerShell is absent.
  IfFileExists "$INSTDIR\resources\native-service\MarshProtectionService.exe" 0 missing_native_payload
  IfFileExists "$INSTDIR\resources\native-service\MarshProtectionClient.exe" 0 missing_native_payload
  IfFileExists "$INSTDIR\resources\native-service\install-service.ps1" 0 missing_native_payload
  IfFileExists "$INSTDIR\resources\native-service\rollback-service-files.ps1" 0 missing_native_payload
  IfFileExists "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" 0 missing_powershell

  DetailPrint "Installing and verifying Marsh native protection service..."
  ClearErrors
  ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\native-service\install-service.ps1"' $0
  ${if} ${Errors}
    MessageBox MB_ICONSTOP|MB_OK "Windows could not start the native service installer. Setup cannot finish because a required component was not installed."
    Abort
  ${ElseIf} $0 != 0
    MessageBox MB_ICONSTOP|MB_OK "The Marsh native service did not pass its installation and authenticated startup checks (exit code $0). Setup cannot finish with an incomplete installation. Check Windows Service Control Manager events or contact the project maintainer."
    Abort
  ${Else}
    DetailPrint "Marsh native protection service installed and authenticated successfully."
  ${endIf}
  Goto install_complete

  missing_native_payload:
    MessageBox MB_ICONSTOP|MB_OK "This installer is incomplete: a required Marsh native service file is missing. No complete installation was made."
    Abort
  missing_powershell:
    MessageBox MB_ICONSTOP|MB_OK "Windows PowerShell is missing. This Windows installation cannot run the required service setup."
    Abort
  install_complete:
!macroend

!macro customUnInstall
  ; Keep the service during an application update. On a real uninstall, stop
  ; and remove it before electron-builder removes $INSTDIR and its resources.
  ${ifNot} ${isUpdated}
    ClearErrors
    ExecWait '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\resources\native-service\remove-service.ps1"' $0
    ${if} ${Errors}
      MessageBox MB_ICONSTOP|MB_OK "MarshAntiVirus could not run the native service removal script. The application will not be removed so the protection service is not left pointing at deleted files."
      Abort
    ${ElseIf} $0 != 0
      MessageBox MB_ICONSTOP|MB_OK "MarshAntiVirus could not stop or remove its native service. The application will not be removed. Please resolve the service issue and try again."
      Abort
    ${endIf}
  ${endIf}
!macroend
