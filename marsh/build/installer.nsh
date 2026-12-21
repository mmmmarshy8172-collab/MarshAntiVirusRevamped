!macro customInstall
  ; The per-machine NSIS installer is elevated. Install and verify the LocalService
  ; component after its protected Program Files resources have been extracted.
  DetailPrint "Installing Marsh native protection service..."
  ClearErrors
  ExecWait '"$SYSDIR\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\\resources\\native-service\\install-service.ps1"' $0
  ${if} ${Errors}
    MessageBox MB_ICONEXCLAMATION|MB_OK "MarshAntiVirus was installed, but Windows could not run the native service installer. The desktop scanner remains available with its PowerShell Authenticode fallback. You can retry by running install-service.bat as administrator from the installed resources\\native-service folder."
  ${ElseIf} $0 != 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "MarshAntiVirus was installed, but the native protection service did not pass its startup and authentication check. The desktop scanner remains available with its PowerShell Authenticode fallback. See the Windows Service Control Manager events, then retry install-service.bat as administrator from the installed resources\\native-service folder."
  ${Else}
    DetailPrint "Marsh native protection service installed and authenticated successfully."
  ${endIf}
!macroend

!macro customUnInstall
  ; Keep the service during an application update. On a real uninstall, stop
  ; and remove it before electron-builder removes $INSTDIR and its resources.
  ${ifNot} ${isUpdated}
    ClearErrors
    ExecWait '"$SYSDIR\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\\resources\\native-service\\remove-service.ps1"' $0
    ${if} ${Errors}
      MessageBox MB_ICONSTOP|MB_OK "MarshAntiVirus could not run the native service removal script. The application will not be removed so the protection service is not left pointing at deleted files."
      Abort
    ${ElseIf} $0 != 0
      MessageBox MB_ICONSTOP|MB_OK "MarshAntiVirus could not stop or remove its native service. The application will not be removed. Please resolve the service issue and try again."
      Abort
    ${endIf}
  ${endIf}
!macroend
