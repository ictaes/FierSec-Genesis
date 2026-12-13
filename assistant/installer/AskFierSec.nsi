; Ask FierSec add-on installer. Build with build.sh (needs NSIS 3: makensis).
; Separate from the main FierSec installer: installs to
; C:\Program Files\FierSec\Assistant, adds a Start menu shortcut, and
; registers its own uninstaller in Settings > Apps. The AI model itself
; (about 2.5 GB) is downloaded by the app the first time it opens.

Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "LogicLib.nsh"

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef STAGE
  !define STAGE "stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "AskFierSec-Setup.exe"
!endif

!define NAME "Ask FierSec"
!define REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\AskFierSec"
!define MAINKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\FierSecGenesis"
!define PS '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass'
; Closes the add-on's window and its AI engine, so their files can be replaced.
!define STOPAPP `${PS} -Command "Get-CimInstance Win32_Process | Where-Object { $$_.CommandLine -like '*FierSec\Assistant\*' -or $$_.ExecutablePath -like '*FierSec\Assistant\*' } | ForEach-Object { Stop-Process -Id $$_.ProcessId -Force -ErrorAction SilentlyContinue }"`

Name "${NAME}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\FierSec\Assistant"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
BrandingText "${NAME} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "FileDescription" "${NAME} add-on installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "FierSec Genesis"

!define MUI_ICON "${STAGE}\fiersec.ico"
!define MUI_UNICON "${STAGE}\fiersec.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TITLE "Add Ask FierSec"
!define MUI_WELCOMEPAGE_TEXT "Ask FierSec is an optional add-on for FierSec Genesis. Ask it things like $\"why is this site blocked?$\" or $\"when did Defender last stop malware?$\" and it answers from FierSec's logs.$\r$\n$\r$\nIt runs a small AI model on this PC, so nothing you ask leaves it. It can only read; it can't change settings.$\r$\n$\r$\nThe first time it opens, it downloads the AI model (about 2.5 GB). While answering it uses about 3 to 4 GB of memory."
!define MUI_FINISHPAGE_TITLE "Ask FierSec is installed"
!define MUI_FINISHPAGE_TEXT "Open it from the FierSec window (Ask FierSec), the FierSec tray menu, or the Start menu."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open Ask FierSec"
!define MUI_FINISHPAGE_RUN_FUNCTION OpenApp

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Ask FierSec" SecMain
  SectionIn RO
  DetailPrint "Closing Ask FierSec if it's open..."
  nsExec::ExecToLog /TIMEOUT=60000 '${STOPAPP}'
  Pop $0
  Sleep 500
  ; Engine files from an older version shouldn't linger.
  RMDir /r "$INSTDIR\llama"
  SetOutPath "$INSTDIR"
  File "${STAGE}\AskFierSec.ps1"
  File "${STAGE}\guide.txt"
  File "${STAGE}\model.json"
  File "${STAGE}\VERSION"
  File "${STAGE}\fiersec.ico"
  File "${STAGE}\THIRD-PARTY.txt"
  SetOutPath "$INSTDIR\llama"
  File /r "${STAGE}\llama\*"
  SetOutPath "$INSTDIR"
  WriteUninstaller "$INSTDIR\Uninstall Ask FierSec.exe"

  ; The FierSec folder is for Administrators only; let users read and run this part.
  nsExec::ExecToLog 'icacls "$INSTDIR" /grant "*S-1-5-32-545:(OI)(CI)RX"'
  Pop $0

  SetShellVarContext all
  CreateShortcut "$SMPROGRAMS\Ask FierSec.lnk" "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" \
    '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "$INSTDIR\AskFierSec.ps1"' \
    "$INSTDIR\fiersec.ico" 0 SW_SHOWMINIMIZED "" "Ask FierSec: questions about what FierSec blocked"

  WriteRegStr HKLM "${REGKEY}" "DisplayName" "${NAME} (FierSec add-on)"
  WriteRegStr HKLM "${REGKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${REGKEY}" "Publisher" "FierSec Genesis"
  WriteRegStr HKLM "${REGKEY}" "DisplayIcon" "$INSTDIR\fiersec.ico"
  WriteRegStr HKLM "${REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${REGKEY}" "UninstallString" '"$INSTDIR\Uninstall Ask FierSec.exe"'
  WriteRegDWORD HKLM "${REGKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${REGKEY}" "NoRepair" 1
SectionEnd

; Open it as the signed-in user, not as Administrator, through Explorer.
Function OpenApp
  SetShellVarContext all
  Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\Ask FierSec.lnk"'
FunctionEnd

Function .onInstSuccess
  ; Updates run quietly from the app, which closes itself; open it again.
  ${If} ${Silent}
    Call OpenApp
  ${EndIf}
FunctionEnd

Section "Uninstall"
  SetRegView 64
  nsExec::ExecToLog /TIMEOUT=60000 '${STOPAPP}'
  Pop $0
  Sleep 500
  SetShellVarContext all
  Delete "$SMPROGRAMS\Ask FierSec.lnk"
  DeleteRegKey HKLM "${REGKEY}"
  RMDir /r "$INSTDIR"
  ; The downloaded model is in the user's own folder.
  SetShellVarContext current
  ${If} ${FileExists} "$LOCALAPPDATA\FierSec\Assistant\*.*"
    MessageBox MB_YESNO|MB_ICONQUESTION "Also delete the downloaded AI model (about 2.5 GB)?$\r$\n$\r$\nKeep it only if you plan to install Ask FierSec again." /SD IDYES IDNO keep
    RMDir /r "$LOCALAPPDATA\FierSec\Assistant"
    keep:
  ${EndIf}
SectionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Ask FierSec needs 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  ReadRegStr $0 HKLM "${MAINKEY}" "DisplayVersion"
  ${If} $0 == ""
    MessageBox MB_OK|MB_ICONSTOP "Ask FierSec is an add-on for FierSec Genesis. Install FierSec Genesis first (FierSecGenesis-Setup.exe), then run this again." /SD IDOK
    Abort
  ${EndIf}
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd
