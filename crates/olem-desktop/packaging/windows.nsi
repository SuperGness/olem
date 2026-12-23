Unicode true
RequestExecutionLevel user
Name "Olem Desktop"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\Olem Desktop"
InstallDirRegKey HKCU "Software\Olem Desktop" "Path"
Icon "Olem.ico"
UninstallIcon "Olem.ico"
SetCompressor /SOLID lzma
!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\OlemDesktop"
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles
Section "Olem Desktop"
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File "olem-desktop.exe"
  File "Olem.ico"
  File "LICENSE"
  File "THIRD_PARTY_NOTICES.md"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Olem Desktop.lnk" "$INSTDIR\olem-desktop.exe" "" "$INSTDIR\Olem.ico"
  WriteRegStr HKCU "Software\Olem Desktop" "Path" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayName" "Olem Desktop"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTALL}" "DisplayIcon" "$INSTDIR\Olem.ico"
  WriteRegStr HKCU "${UNINSTALL}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
SectionEnd
Section "Uninstall"
  SetShellVarContext current
  Delete "$SMPROGRAMS\Olem Desktop.lnk"
  Delete "$INSTDIR\olem-desktop.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY_NOTICES.md"
  Delete "$INSTDIR\Olem.ico"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL}"
  DeleteRegKey HKCU "Software\Olem Desktop"
SectionEnd
