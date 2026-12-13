; FierSec Genesis installer. Build with build.sh (needs NSIS 3: makensis).
; Installs the scripts to C:\Program Files\FierSec\Setup, runs setup.ps1
; (blocking + tray app), and registers an uninstaller in Settings > Apps.

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"
!include "TextFunc.nsh"
!include "Sections.nsh"

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef STAGE
  !define STAGE "stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "FierSecGenesis-Setup.exe"
!endif

!define NAME "FierSec Genesis"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\FierSecGenesis"
; 64-bit PowerShell, even though the installer itself is a 32-bit program.
!define PS '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass'

Name "${NAME}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\FierSec\Setup"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
BrandingText "${NAME} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "FileDescription" "${NAME} installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "FierSec Genesis"

!define MUI_ICON "${STAGE}\gui\fiersec.ico"
!define MUI_UNICON "${STAGE}\gui\fiersec.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Install ${NAME}"
!define MUI_WELCOMEPAGE_TEXT "FierSec blocks ads, trackers, malware and phishing sites for every app on this PC, using AdGuard Home running on this PC.$\r$\n$\r$\nSetup installs AdGuard Home (included, checked against its published checksum), points Windows DNS at it, and adds the FierSec app next to your clock.$\r$\n$\r$\nYou can remove everything later from Settings > Apps."
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_FINISHPAGE_TITLE "FierSec is installed"
!define MUI_FINISHPAGE_TEXT "Look for the green shield next to your clock (you may need to click the ^ arrow). Click it to see what's being blocked.$\r$\n$\r$\nTo use the VPN on public Wi-Fi, see docs\windows-local.md in the FierSec repo."

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"


Section "FierSec blocking and app" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  File "${STAGE}\*.ps1"
  SetOutPath "$INSTDIR\packages"
  File "${STAGE}\packages\*"
  SetOutPath "$INSTDIR\gui"
  File "${STAGE}\gui\*.ps1"
  File "${STAGE}\gui\*.cmd"
  File "${STAGE}\gui\*.json"
  File "${STAGE}\gui\fiersec.ico"
  File /r "${STAGE}\gui\Extension"
  WriteUninstaller "$INSTDIR\Uninstall FierSec.exe"

  WriteRegStr HKLM "${REGKEY}" "DisplayName" "${NAME}"
  WriteRegStr HKLM "${REGKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${REGKEY}" "Publisher" "FierSec Genesis"
  WriteRegStr HKLM "${REGKEY}" "DisplayIcon" "$INSTDIR\gui\fiersec.ico"
  WriteRegStr HKLM "${REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REGKEY}" "UninstallString" '"$INSTDIR\Uninstall FierSec.exe"'
  WriteRegDWORD HKLM "${REGKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${REGKEY}" "NoRepair" 1
SectionEnd

Section "Start FierSec when I sign in" SecAutostart
SectionEnd

; Runs last, once the chosen options are known.
Section "-Run setup"
  StrCpy $1 ""
  ${IfNot} ${SectionIsSelected} ${SecAutostart}
    StrCpy $1 " -NoAutostart"
  ${EndIf}
  DetailPrint "Setting up FierSec. This takes a minute..."
  InitPluginsDir
  Delete "$PLUGINSDIR\result.txt"
  ; Never wait forever: give up after 10 minutes.
  nsExec::ExecToLog /TIMEOUT=600000 '${PS} -File "$INSTDIR\setup.ps1" -ResultFile "$PLUGINSDIR\result.txt"$1'
  Pop $0
  StrCpy $3 ""
  StrCpy $4 ""
  ClearErrors
  FileOpen $2 "$PLUGINSDIR\result.txt" r
  ${IfNot} ${Errors}
    FileRead $2 $3
    FileRead $2 $4
    FileClose $2
  ${EndIf}
  Delete "$PLUGINSDIR\result.txt"
  ${TrimNewLines} "$3" $3
  ${TrimNewLines} "$4" $4
  ${If} $3 != "OK"
    ${If} $4 == ""
      StrCpy $4 "Setup stopped unexpectedly (code $0)."
    ${EndIf}
    MessageBox MB_OK|MB_ICONSTOP "Setup couldn't finish:$\r$\n$\r$\n$4$\r$\n$\r$\nRun the installer again, or remove FierSec from Settings > Apps to undo any partial changes." /SD IDOK
    Abort
  ${EndIf}
  ${If} $4 != ""
  ${AndIfNot} ${Silent}
    MessageBox MB_OK|MB_ICONINFORMATION "Blocking is on.$\r$\n$\r$\nYour AdGuard Home panel password (user: admin) is:$\r$\n$\r$\n$4$\r$\n$\r$\nThe FierSec app already knows it. Save it in your password manager now (Ctrl+C copies this message); it won't be shown again."
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetRegView 64
  DetailPrint "Removing FierSec and putting your DNS settings back..."
  ; uninstall.ps1 removes C:\Program Files\FierSec, including this folder.
  nsExec::ExecToLog /TIMEOUT=600000 '${PS} -File "$INSTDIR\uninstall.ps1"'
  Pop $0
  DeleteRegKey HKLM "${REGKEY}"
  RMDir /r "$INSTDIR"
  RMDir "$PROGRAMFILES64\FierSec"
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "FierSec Genesis needs 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  ; Updating: keep the earlier choice about starting at sign-in.
  ReadRegStr $0 HKLM "${REGKEY}" "DisplayVersion"
  ${If} $0 != ""
    SetShellVarContext all
    ${IfNot} ${FileExists} "$SMSTARTUP\FierSec Genesis.lnk"
      !insertmacro UnselectSection ${SecAutostart}
    ${EndIf}
  ${EndIf}
FunctionEnd
