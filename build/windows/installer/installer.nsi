; MuBox NSIS installer (MuBox-Slim-Setup.exe)
;
; Self-contained script: CI builds the portable build\bin\MuBox.exe with
; `wails build` first, then compiles this script directly with makensis
; (instead of `wails build -nsis`, whose generated project.nsi /
; wails_tools.nsh template macros vary between Wails versions). This keeps
; the installer name, shortcuts, admin level and install directory under
; our control and independent of the Wails template.
;
; Run from the repository root, e.g.:
;   makensis /DPRODUCT_VERSION=0.2.0 /DPRODUCT_VERSION4=0.2.0.0 ^
;     "/DSOURCE_EXE=$PWD\build\bin\MuBox.exe" ^
;     "/DOUTPUT_FILE=$PWD\build\bin\MuBox-Slim-Setup.exe" ^
;     "/DLICENSE_FILE=$PWD\LICENSE" ^
; NOTE: makensis resolves relative File/OutFile paths against the
; script directory (build\windows\installer), NOT the working
; directory — CI must pass absolute paths (windows-build #8 failed
; with File: "build\bin\MuBox.exe" -> no files found). The defaults
; below are script-relative so a bare `makensis installer.nsi` from
; the repo root also works.
;     build\windows\installer\installer.nsi
; PRODUCT_VERSION must match info.productVersion in wails.json
; (CI reads it from wails.json and passes it in; the defaults below are
; only for manual runs and must be kept in sync).
;
; User data lives in %AppData%\MuBox (os.UserConfigDir). Neither install,
; upgrade nor uninstall ever touches that directory, so overwriting an
; existing installation keeps nodes/settings.

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifndef PRODUCT_VERSION
  !define PRODUCT_VERSION "0.2.0"
!endif
!ifndef PRODUCT_VERSION4
  !define PRODUCT_VERSION4 "0.2.0.0"
!endif
!ifndef SOURCE_EXE
  !define SOURCE_EXE "..\..\bin\MuBox.exe"
!endif
!ifndef OUTPUT_FILE
  !define OUTPUT_FILE "..\..\bin\MuBox-Slim-Setup.exe"
!endif
!ifndef LICENSE_FILE
  !define LICENSE_FILE "..\..\..\LICENSE"
!endif

!define PRODUCT_NAME "MuBox"
!define PRODUCT_PUBLISHER "MuBox"
!define PRODUCT_EXE "MuBox.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\MuBox"

Name "${PRODUCT_NAME} ${PRODUCT_VERSION}"
Caption "${PRODUCT_NAME} ${PRODUCT_VERSION} 安装程序"
OutFile "${OUTPUT_FILE}"
; Per-machine install for all users. TUN needs administrator rights, and
; MuBox.exe itself also declares requireAdministrator in its manifest
; (build\windows\wails.exe.manifest), so the installer asks for elevation
; up front as well.
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\MuBox"
InstallDirRegKey HKLM "Software\MuBox" "InstallDir"
BrandingText "MuBox ${PRODUCT_VERSION}"
ShowInstDetails show
ShowUninstDetails show
VIProductVersion "${PRODUCT_VERSION4}"
VIFileVersion "${PRODUCT_VERSION4}"
VIAddVersionKey "ProductName" "MuBox"
VIAddVersionKey "CompanyName" "${PRODUCT_PUBLISHER}"
VIAddVersionKey "FileDescription" "MuBox ${PRODUCT_VERSION} 安装程序"
VIAddVersionKey "FileVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 MuBox. Licensed under GPL-3.0."
VIAddVersionKey "OriginalFilename" "MuBox-Slim-Setup.exe"
VIAddVersionKey "InternalName" "MuBox-Slim-Setup"
VIAddVersionKey "Comments" "MuBox for Windows - sing-box proxy client (six protocols, TUN global/smart routing, chain proxy)"

!include "MUI2.nsh"
!include "x64.nsh"

; Wails generates build\windows\icon.ico during `wails build`; use it for
; the installer when present, otherwise fall back to the NSIS default icon
; instead of failing the compile.
!if /FileExists "..\icon.ico"
  !define MUI_ICON "..\icon.ico"
  !define MUI_UNICON "..\icon.ico"
!endif
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "立即运行 MuBox"

; Directory page: the user may freely choose any drive/folder
; (C:, D:, E:, F:, ...). The default is C:\Program Files\MuBox and an
; upgrade pre-fills the previous install directory (see .onInit).
!define MUI_DIRECTORYPAGE_TEXT_TOP "选择 MuBox 的安装文件夹。可以自由选择任意盘符和文件夹（例如 C、D、E、F 盘），不局限于 C 盘。"
!define MUI_DIRECTORYPAGE_TEXT_DESTINATION "安装文件夹（可点“浏览”选择任意盘符）"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "SimpChinese"
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "MuBox 仅支持 64 位 Windows 10/11。"
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  ; Remember the previous install directory on upgrade, whichever drive
  ; it is on. Read manually under the 64-bit registry view: the
  ; InstallDirRegKey lookup runs before .onInit in the installer's
  ; default (32-bit) view and would miss the value written below with
  ; SetRegView 64. A fresh install keeps the $PROGRAMFILES64\MuBox
  ; default; the directory page lets the user change it to any drive.
  ReadRegStr $0 HKLM "Software\MuBox" "InstallDir"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
  ${EndIf}
FunctionEnd

Section "MuBox" SecMain
  SectionIn RO
  SetRegView 64
  SetShellVarContext all
  SetOutPath "$INSTDIR"
  SetOverwrite on
  ; If MuBox is currently running the exe is locked and NSIS shows its
  ; retry/abort dialog; close MuBox (including the tray) and retry.
  File "/oname=${PRODUCT_EXE}" "${SOURCE_EXE}"
  File "/oname=LICENSE.txt" "${LICENSE_FILE}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Shortcuts for all users (desktop + start menu).
  CreateDirectory "$SMPROGRAMS\MuBox"
  CreateShortcut "$SMPROGRAMS\MuBox\MuBox.lnk" "$INSTDIR\${PRODUCT_EXE}" "" "$INSTDIR\${PRODUCT_EXE}" 0
  CreateShortcut "$SMPROGRAMS\MuBox\卸载 MuBox.lnk" "$INSTDIR\Uninstall.exe" "" "$INSTDIR\Uninstall.exe" 0
  CreateShortcut "$DESKTOP\MuBox.lnk" "$INSTDIR\${PRODUCT_EXE}" "" "$INSTDIR\${PRODUCT_EXE}" 0

  ; Remember the install directory so an upgrade installs over the same
  ; location, and register the uninstall entry (设置 / 控制面板).
  WriteRegStr HKLM "Software\MuBox" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\MuBox" "Version" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "Software\MuBox" "ProductName" "MuBox"
  WriteRegStr HKLM "Software\MuBox" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "MuBox ${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  Delete "$DESKTOP\MuBox.lnk"
  Delete "$SMPROGRAMS\MuBox\MuBox.lnk"
  Delete "$SMPROGRAMS\MuBox\卸载 MuBox.lnk"
  RMDir "$SMPROGRAMS\MuBox"
  Delete "$INSTDIR\${PRODUCT_EXE}"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\Uninstall.exe"
  ; Non-recursive: only removed when empty, so anything the user placed
  ; in the install directory survives. %AppData%\MuBox (nodes/settings)
  ; is intentionally left untouched.
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
  DeleteRegKey HKLM "Software\MuBox"
SectionEnd
