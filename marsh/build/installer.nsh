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
