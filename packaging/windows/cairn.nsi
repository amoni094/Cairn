!define APPNAME "Cairn"
!define APPVERSION "0.1.0"
!define PUBLISHER "Cairn"
!define INSTALLDIRREGKEY "SOFTWARE\Cairn"

OutFile "Cairn-${APPVERSION}-Setup.exe"
InstallDir "$PROGRAMFILES64\Cairn"
InstallDirRegKey HKLM "${INSTALLDIRREGKEY}" "Install_Dir"
RequestExecutionLevel admin

Page directory
Page instfiles
UninstPage instfiles

Section "Cairn (required)"
    SetOutPath $INSTDIR
    File "cairn.exe"
    File /oname=wintun.dll "wintun.dll"
    WriteRegStr HKLM "${INSTALLDIRREGKEY}" "Install_Dir" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cairn" "DisplayName" "Cairn"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cairn" "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteUninstaller "$INSTDIR\uninstall.exe"
    CreateShortcut "$DESKTOP\Cairn.lnk" "$INSTDIR\cairn.exe"
    CreateDirectory "$SMPROGRAMS\Cairn"
    CreateShortcut "$SMPROGRAMS\Cairn\Cairn.lnk" "$INSTDIR\cairn.exe"
SectionEnd

Section "Uninstall"
    Delete "$INSTDIR\cairn.exe"
    Delete "$INSTDIR\wintun.dll"
    Delete "$INSTDIR\uninstall.exe"
    RMDir "$INSTDIR"
    Delete "$DESKTOP\Cairn.lnk"
    RMDir /r "$SMPROGRAMS\Cairn"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Cairn"
    DeleteRegKey HKLM "${INSTALLDIRREGKEY}"
SectionEnd
