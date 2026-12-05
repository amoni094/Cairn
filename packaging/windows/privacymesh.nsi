!define APPNAME "PrivacyMesh"
!define APPVERSION "0.1.0"
!define PUBLISHER "PrivacyMesh"
!define INSTALLDIRREGKEY "SOFTWARE\PrivacyMesh"

OutFile "PrivacyMesh-${APPVERSION}-Setup.exe"
InstallDir "$PROGRAMFILES64\PrivacyMesh"
InstallDirRegKey HKLM "${INSTALLDIRREGKEY}" "Install_Dir"
RequestExecutionLevel admin

Page directory
Page instfiles
UninstPage instfiles

Section "PrivacyMesh (required)"
    SetOutPath $INSTDIR
    File "privacymesh.exe"
    File /oname=wintun.dll "wintun.dll"
    WriteRegStr HKLM "${INSTALLDIRREGKEY}" "Install_Dir" "$INSTDIR"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PrivacyMesh" "DisplayName" "PrivacyMesh"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PrivacyMesh" "UninstallString" '"$INSTDIR\uninstall.exe"'
    WriteUninstaller "$INSTDIR\uninstall.exe"
    CreateShortcut "$DESKTOP\PrivacyMesh.lnk" "$INSTDIR\privacymesh.exe"
    CreateDirectory "$SMPROGRAMS\PrivacyMesh"
    CreateShortcut "$SMPROGRAMS\PrivacyMesh\PrivacyMesh.lnk" "$INSTDIR\privacymesh.exe"
SectionEnd

Section "Uninstall"
    Delete "$INSTDIR\privacymesh.exe"
    Delete "$INSTDIR\wintun.dll"
    Delete "$INSTDIR\uninstall.exe"
    RMDir "$INSTDIR"
    Delete "$DESKTOP\PrivacyMesh.lnk"
    RMDir /r "$SMPROGRAMS\PrivacyMesh"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\PrivacyMesh"
    DeleteRegKey HKLM "${INSTALLDIRREGKEY}"
SectionEnd
