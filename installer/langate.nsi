Unicode true
RequestExecutionLevel user
!include LogicLib.nsh
!include x64.nsh
!include FileFunc.nsh
!include WinMessages.nsh
Name "Langate"
OutFile "${OUTPUT}"
Icon "..\assets\icon\langate.ico"
UninstallIcon "..\assets\icon\langate.ico"
SetCompressor /FINAL lzma
SetCompressorDictSize 16
AutoCloseWindow true
ShowInstDetails nevershow
ShowUninstDetails nevershow
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Langate"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "Langate Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Langate"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\${PRODUCT}"
!define PROTO "Software\Classes\${PROTOCOL}"
!define RUN "Software\Microsoft\Windows\CurrentVersion\Run"
!define BASE "$PROGRAMFILES64\${PRODUCT}"
InstallDir ""
Var clientRoot
Var packageRoot
Var rootIndex
Var createdRoot
Var oldCommand
Var mutex
Var entry
Var search
Var marker
Var folder
Var setupStage
Var legacyUplink
Var isUpdate

!macro openSshFiles action
    !insertmacro ${action} "sshd.exe"
    !insertmacro ${action} "sshd-auth.exe"
    !insertmacro ${action} "sshd-session.exe"
    !insertmacro ${action} "ssh-shellhost.exe"
    !insertmacro ${action} "ssh.exe"
    !insertmacro ${action} "ssh-keygen.exe"
    !insertmacro ${action} "libcrypto.dll"
    !insertmacro ${action} "moduli"
    !insertmacro ${action} "LICENSE.txt"
    !insertmacro ${action} "NOTICE.txt"
!macroend

!macro includeOpenSsh name
    File "${OPENSSH}\${name}"
!macroend

; Журнал Windows доступен и обычному клиенту, и системной части установщика.
!macro setupEvent stage result details
    Push $7
    Push $8
    Push $9
    System::Call 'advapi32::RegisterEventSourceW(p 0, w "Langate Setup") p.r7'
    ${If} $7 != 0
        System::Call '*(&w256 "product=${PRODUCT} version=${VERSION} stage=${stage} result=${result} ${details}") p.r8'
        System::Call '*(p r8) p.r9'
        !if "${result}" == "failed"
            System::Call 'advapi32::ReportEventW(p r7, i 1, i 0, i 1000, p 0, i 1, i 0, p r9, p 0)'
        !else
            System::Call 'advapi32::ReportEventW(p r7, i 4, i 0, i 1000, p 0, i 1, i 0, p r9, p 0)'
        !endif
        System::Free $9
        System::Free $8
        System::Call 'advapi32::DeregisterEventSource(p r7)'
    ${EndIf}
    Pop $9
    Pop $8
    Pop $7
!macroend

!macro runElevated executable arguments
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "run-elevated.ps1"
    nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\run-elevated.ps1" -Executable "${executable}" -ArgumentLine "${arguments}"'
    Pop $1
    Pop $0
    ClearErrors
    ${If} $1 == "error"
    ${OrIf} $1 == "timeout"
        StrCpy $1 65567
    ${EndIf}
!macroend

!macro osinit
    SetShellVarContext all
    SetRegView 64
    ${IfNot} ${RunningX64}
        SetErrorLevel 24
        Quit
    ${EndIf}
!macroend

!macro lock
    System::Call 'kernel32::CreateMutexW(p 0,i 0,w "Local\${PRODUCT}-Package") p.r0 ?e'
    Pop $1
    StrCpy $mutex $0
    ${If} $0 == 0
    ${OrIf} $1 == 183
        SetErrorLevel 23
        Quit
    ${EndIf}
!macroend

!macro regularDirectory path onUnsafe
    System::Call 'kernel32::GetFileAttributesW(w "${path}") i.r8'
    ${If} $8 != -1
        IntOp $8 $8 & 0x400
        ${If} $8 != 0
            Goto ${onUnsafe}
        ${EndIf}
    ${EndIf}
!macroend

!getdllversion /packed "${BIN}\langate.exe" ClientVersion_

; Сравниваем версии установленного клиента и пакета.
Function DetectInstallMode
    StrCpy $legacyUplink 0
    ReadRegStr $2 HKCU "Software\${PRODUCT}\Installer" "InstallLocation"
    ${If} $2 == ""
        ReadRegStr $2 HKCU "${ARP}" "InstallLocation"
    ${EndIf}
    ${If} $2 == ""
        ReadRegStr $2 HKLM "${ARP}" "InstallLocation"
    ${EndIf}
    ${If} $2 != ""
        ${If} ${FileExists} "$2\langate.exe"
            StrCpy $2 "$2\langate.exe"
        ${Else}
            StrCpy $2 ""
        ${EndIf}
    ${EndIf}
    !if "${PRODUCT}" == "Langate"
        ${If} $2 == ""
            ReadRegStr $2 HKCU "Software\Uplink\Installer" "InstallLocation"
            ${If} $2 == ""
                ReadRegStr $2 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Uplink" "InstallLocation"
            ${EndIf}
            ${If} $2 == ""
                ReadRegStr $2 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Uplink" "InstallLocation"
            ${EndIf}
            ${If} $2 != ""
                ${If} ${FileExists} "$2\uplink.exe"
                    StrCpy $2 "$2\uplink.exe"
                    StrCpy $legacyUplink 1
                ${Else}
                    StrCpy $2 ""
                ${EndIf}
            ${EndIf}
        ${EndIf}
    !endif
    Call CompareInstalledExe
FunctionEnd

Function CompareInstalledExe
    StrCmp $2 "" absent
    IfFileExists "$2" compare absent
compare:
    ClearErrors
    GetDLLVersion "$2" $3 $4
    IfErrors repair
    IntCmpU $3 ${ClientVersion_HIGH} 0 update olderPackage
    IntCmpU $4 ${ClientVersion_LOW} repair update olderPackage
absent:
    Push "install"
    Return
repair:
    Push "reinstall"
    Return
update:
    Push "update"
    Return
olderPackage:
    Push "downgrade"
FunctionEnd

Function .onInit
    !insertmacro osinit
    StrCpy $clientRoot "$INSTDIR"
    ${If} $clientRoot == ""
        ReadRegStr $clientRoot HKCU "Software\${PRODUCT}\Installer" "PackageRoot"
        ${If} $clientRoot == ""
            ReadRegStr $clientRoot HKCU "${ARP}" "PackageRoot"
        ${EndIf}
        ${If} $clientRoot == ""
            ReadRegStr $clientRoot HKLM "${ARP}" "PackageRoot"
        ${EndIf}
        ${If} $clientRoot == ""
            StrCpy $clientRoot "${BASE}"
        ${EndIf}
    ${EndIf}
    StrCpy $packageRoot "${BASE}"
    ${GetRoot} "$packageRoot" $0
    ${If} $0 == ""
        SetErrorLevel 2
        Quit
    ${EndIf}
    StrCpy $INSTDIR "$packageRoot\packages\${TAG}"
    IfSilent backend
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "/oname=setup-ui.exe" "${BIN}\langate-window.exe"
    Call DetectInstallMode
    Pop $1
    StrCpy $0 2
    ExecWait '"$PLUGINSDIR\setup-ui.exe" --setup-ui "$1" "$EXEPATH" "$clientRoot\packages\${TAG}" "${VERSION}" "${PRODUCT}"' $0
    SetErrorLevel $0
    Quit
backend:
    ${GetParameters} $2
    ClearErrors
    ${GetOptions} $2 "/UPLINKMACHINE" $3
    IfErrors caller
    UserInfo::GetAccountType
    Pop $1
    StrCmp $1 "Admin" elevated
    !insertmacro setupEvent "machine_privileges" "failed" "exit=2"
    SetErrorLevel 2
    Quit
caller:
    StrCpy $isUpdate 0
    ClearErrors
    ${GetOptions} $2 "/UPLINKUPDATE" $3
    IfErrors callerInstall
    Call DetectInstallMode
    Pop $1
    StrCmp $1 "update" callerUpdate
    !insertmacro setupEvent "client_version_check" "failed" "exit=28"
    SetErrorLevel 28
    Quit
callerUpdate:
    StrCpy $isUpdate 1
    StrCpy $2 "/S /UPLINKMACHINE /UPLINKUPDATE"
    Goto callerReady
callerInstall:
    StrCpy $isUpdate 0
    StrCpy $2 "/S /UPLINKMACHINE"
callerReady:
    UserInfo::GetAccountType
    Pop $1
    ClearErrors
    !ifdef QA_ELEVATION
        Goto requestElevation
    !endif
    StrCmp $1 "Admin" 0 requestElevation
    ExecWait '"$EXEPATH" $2' $1
    Goto machineResult
requestElevation:
    !insertmacro runElevated "$EXEPATH" "$2"
machineResult:
    ${If} ${Errors}
        !insertmacro setupEvent "machine_launch" "failed" "exit=2"
        StrCpy $1 2
        Goto clientDone
    ${EndIf}
    ${If} $1 >= 65536
        IntOp $0 $1 & 65535
        StrCpy $1 2
        ${If} $0 == 5
        ${OrIf} $0 == 1223
            StrCpy $1 $0
        ${EndIf}
        !insertmacro setupEvent "machine_launch" "failed" "exit=$1 win32=$0"
        Goto clientDone
    ${EndIf}
    ${If} $1 != 0
        !insertmacro setupEvent "machine_install" "failed" "exit=$1"
        Goto clientDone
    ${EndIf}
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "client-location.ps1"
    ${If} $legacyUplink == 1
    ${AndIf} $isUpdate == 1
        nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\client-location.ps1" Install "${PRODUCT}" "$clientRoot" "${TAG}" -LegacyBridge'
    ${Else}
        nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\client-location.ps1" Install "${PRODUCT}" "$clientRoot" "${TAG}"'
    ${EndIf}
    Pop $1
    Pop $2
    ${If} $1 >= 65536
        IntOp $3 $1 >> 16
        IntOp $4 $1 & 65535
        ${Switch} $3
            ${Case} 1
                StrCpy $setupStage "client_package"
                ${Break}
            ${Case} 2
                StrCpy $setupStage "client_files"
                ${Break}
            ${Case} 3
                StrCpy $setupStage "client_registration"
                ${Break}
            ${Case} 4
                StrCpy $setupStage "client_shortcut"
                ${Break}
            ${Default}
                StrCpy $setupStage "client_location"
        ${EndSwitch}
        !insertmacro setupEvent "$setupStage" "failed" "exit=1 error=$4"
        StrCpy $1 1
    ${ElseIf} $1 != 0
        !insertmacro setupEvent "client_location" "failed" "exit=$1"
    ${Else}
        !insertmacro setupEvent "client_location" "ok" "exit=0"
        SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=200
    ${EndIf}
clientDone:
    SetErrorLevel $1
    Quit
elevated:
    !insertmacro lock
    ${GetParameters} $0
    ClearErrors
    ${GetOptions} $0 "/UPLINKUPDATE" $1
    IfErrors normalInstall
    ReadRegStr $2 HKLM "${ARP}" "InstallLocation"
    ${If} $2 != ""
        StrCpy $2 "$2\langate.exe"
    ${EndIf}
    Call CompareInstalledExe
    Pop $1
    StrCmp $1 "install" normalInstall
    StrCmp $1 "update" normalInstall
    ${If} $1 == "reinstall"
        ReadRegStr $2 HKLM "${ARP}" "InstallLocation"
        ${If} $2 == "$INSTDIR"
            SetErrorLevel 0
            Quit
        ${EndIf}
    ${EndIf}
    !insertmacro setupEvent "machine_version_check" "failed" "exit=28"
    SetErrorLevel 28
    Quit
normalInstall:
FunctionEnd

Section
    StrCpy $setupStage "machine_paths"
    ReadRegStr $0 HKLM "${PROTO}" ""
    ReadRegStr $oldCommand HKLM "${PROTO}\shell\open\command" ""
    ${If} $0 != ""
    ${AndIf} $0 != "URL:Langate Invitation"
        !insertmacro setupEvent "machine_protocol" "failed" "exit=21"
        SetErrorLevel 21
        Quit
    ${EndIf}
    !insertmacro regularDirectory "${BASE}\networks" failed
    !insertmacro regularDirectory "$packageRoot" failed
    !insertmacro regularDirectory "${BASE}\bin" failed
    !insertmacro regularDirectory "${BASE}\bin\langatectl.exe" failed
    !insertmacro regularDirectory "$packageRoot\packages" failed
    !insertmacro regularDirectory "$INSTDIR" failed
    !insertmacro regularDirectory "$INSTDIR\openssh" failed
    StrLen $0 "$INSTDIR\langate-network-service.exe"
    ${If} $0 >= 260
        !insertmacro setupEvent "$setupStage" "failed" "exit=2"
        SetErrorLevel 2
        Quit
    ${EndIf}
    ClearErrors
    ReadRegDWORD $createdRoot HKLM "${ARP}\Roots" "$packageRoot"
    ${If} ${Errors}
        StrCpy $createdRoot 1
        IfFileExists "$packageRoot\." 0 +2
        StrCpy $createdRoot 0
    ${EndIf}
    !macro checkFile path
        IfFileExists "${path}" 0 +5
        ClearErrors
        FileOpen $0 "${path}" a
        IfErrors locked
        FileClose $0
    !macroend
    !insertmacro checkFile "$INSTDIR\langate.exe"
    !insertmacro checkFile "$INSTDIR\langate-window.exe"
    !insertmacro checkFile "$INSTDIR\langatectl.exe"
    !insertmacro checkFile "${BASE}\bin\langatectl.exe"
    StrCpy $setupStage "machine_files"
    ClearErrors
    SetOutPath "$INSTDIR"
    ; Содержимое каждой версии адресуется хешем всего пакета.
    SetOverwrite on
    File "${BIN}\langate.exe"
    File "${BIN}\langate-window.exe"
    File "${BIN}\langatectl.exe"
    File "..\assets\fonts\Inter-LICENSE.txt"
    File "${BIN}\langate-network-service.exe"
    File "${ENGINE}\langate-engine.exe"
    File "${ENGINE}\wintun.dll"
    File "${ENGINE}\Packet.dll"
    File "${ENGINE}\WinDivert64.sys"
    File "${ENGINE}\WinDivert.dll"
    File "${ENGINE}\WinDivert-LICENSE.txt"
    File "manage-service.ps1"
    File "EasyTier-LICENSE.txt"
    SetOutPath "$INSTDIR\openssh"
    !insertmacro openSshFiles includeOpenSsh
    SetOutPath "$INSTDIR"
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    IfErrors failed
    FileOpen $0 "$INSTDIR\package.id" w
    FileWrite $0 "${PRODUCT}|${TAG}"
    FileClose $0
    IfErrors failed
    nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\manage-service.ps1" Install "${PRODUCT}" "${TAG}"'
    Pop $0
    Pop $2
    ${If} $0 != 0
        !insertmacro setupEvent "machine_service" "failed" "exit=2 helper_exit=$0"
        SetErrorLevel 2
        Quit
    ${EndIf}
    StrCpy $setupStage "machine_registration"
    SetOutPath "${BASE}\bin"
    File "/oname=langatectl.exe" "${BIN}\langatectl-launcher.exe"
    SetOutPath "$INSTDIR"
    IfErrors failed
    CreateShortCut "$SMPROGRAMS\${PRODUCT}.lnk" "$INSTDIR\langate.exe"
    WriteRegStr HKLM "${PROTO}" "" "URL:Langate Invitation"
    WriteRegStr HKLM "${PROTO}" "URL Protocol" ""
    WriteRegStr HKLM "${PROTO}\DefaultIcon" "" '"$INSTDIR\langate.exe",0'
    WriteRegStr HKLM "${PROTO}\shell\open\command" "" '"$INSTDIR\langate.exe" "%1"'
    WriteRegStr HKLM "${ARP}" "DisplayName" "${PRODUCT}"
    WriteRegStr HKLM "${ARP}" "DisplayVersion" "${VERSION}"
    WriteRegStr HKLM "${ARP}" "Publisher" "Langate"
    WriteRegStr HKLM "${ARP}" "DisplayIcon" "$INSTDIR\langate.exe"
    WriteRegStr HKLM "${ARP}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${ARP}" "PackageRoot" "$packageRoot"
    WriteRegDWORD HKLM "${ARP}\Roots" "$packageRoot" $createdRoot
    WriteRegStr HKLM "${ARP}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegStr HKLM "${ARP}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
    WriteRegDWORD HKLM "${ARP}" "NoModify" 1
    WriteRegDWORD HKLM "${ARP}" "NoRepair" 1
    IfErrors failed
    !if "${PRODUCT}" == "Langate"
        ReadRegStr $0 HKLM "Software\Classes\uplink" ""
        ${If} $0 == ""
        ${OrIf} $0 == "URL:Uplink Invitation"
        ${OrIf} $0 == "URL:Langate Invitation"
            WriteRegStr HKLM "Software\Classes\uplink" "" "URL:Langate Invitation"
            WriteRegStr HKLM "Software\Classes\uplink" "URL Protocol" ""
            WriteRegStr HKLM "Software\Classes\uplink\DefaultIcon" "" '"$INSTDIR\langate.exe",0'
            WriteRegStr HKLM "Software\Classes\uplink\shell\open\command" "" '"$INSTDIR\langate.exe" "%1"'
        ${EndIf}
        DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Uplink"
        Delete "$SMPROGRAMS\Uplink.lnk"
        ClearErrors
        Delete "$PROGRAMFILES64\Uplink\bin\uplinkctl.exe"
        RMDir "$PROGRAMFILES64\Uplink\bin"
        ClearErrors
    !endif
    System::Call 'shell32::SHChangeNotify(i 0x08000000,i 0,p 0,p 0)'
    !insertmacro setupEvent "machine_install" "ok" "exit=0"
    SetErrorLevel 0
    Goto done
locked:
    !insertmacro setupEvent "machine_files" "failed" "exit=22"
    SetErrorLevel 22
    Quit
failed:
    !insertmacro setupEvent "$setupStage" "failed" "exit=2"
    SetErrorLevel 2
done:
SectionEnd

Var machineOnly
Var userPurge

Function un.userCleanup
    InitPluginsDir
    SetOutPath "$PLUGINSDIR"
    File "client-location.ps1"
    nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\client-location.ps1" Remove "${PRODUCT}"'
    Pop $0
    Pop $2
    StrCmp $0 0 +3
    SetErrorLevel 28
    Quit
    File "/oname=cleanup-user.ps1" "cleanup-user.ps1"
    SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=200
    nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\cleanup-user.ps1" "${PRODUCT}" $userPurge'
    Pop $0
    Pop $2
    StrCmp $0 0 +3
    SetErrorLevel 28
    Quit
FunctionEnd

Function un.onInit
    !insertmacro osinit
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    ${If} $0 != "$INSTDIR"
        SetErrorLevel 2
        Quit
    ${EndIf}
    IfSilent backend
    InitPluginsDir
    CopyFiles /SILENT "$INSTDIR\langate-window.exe" "$PLUGINSDIR\setup-ui.exe"
    StrCpy $0 2
    ExecWait '"$PLUGINSDIR\setup-ui.exe" --setup-ui remove "$EXEPATH" "$INSTDIR" "${VERSION}" "${PRODUCT}"' $0
    SetErrorLevel $0
    Quit
backend:
    ${GetParameters} $2
    StrCpy $userPurge ""
    ClearErrors
    ${GetOptions} $2 "/PURGEDATA" $3
    IfErrors +2
    StrCpy $userPurge "-Purge"
    StrCpy $machineOnly 0
    ClearErrors
    ${GetOptions} $2 "/UPLINKMACHINE" $3
    IfErrors +2
    StrCpy $machineOnly 1
    UserInfo::GetAccountType
    Pop $1
    StrCmp $machineOnly 1 elevated
    !ifdef QA_ELEVATION
        Goto requestElevation
    !endif
    StrCmp $1 "Admin" elevated
requestElevation:
    ; Системный процесс должен работать вне папки, которую он удаляет.
    InitPluginsDir
    ClearErrors
    CopyFiles /SILENT "$INSTDIR\Uninstall.exe" "$PLUGINSDIR\remove-machine.exe"
    ${If} ${Errors}
        SetErrorLevel 2
        Quit
    ${EndIf}
    !insertmacro runElevated "$PLUGINSDIR\remove-machine.exe" "/S /UPLINKMACHINE _?=$INSTDIR"
    ${If} $1 >= 65536
        IntOp $0 $1 & 65535
        !insertmacro setupEvent "machine_uninstall_launch" "failed" "exit=2 win32=$0"
        StrCpy $1 2
    ${EndIf}
    StrCmp $1 0 0 callerDone
    Call un.userCleanup
    StrCpy $1 0
callerDone:
    SetErrorLevel $1
    Quit
elevated:
    StrCmp $1 "Admin" +3
    SetErrorLevel 2
    Quit
    !insertmacro lock
FunctionEnd

Function un.package
    ; Удаляем только перечисленные файлы из помеченных каталогов пакета.
    StrCpy $folder "$packageRoot\packages\$entry"
    System::Call 'kernel32::GetFileAttributesW(w "$folder") i.r0'
    IntOp $0 $0 & 0x400
    StrCmp $0 0 +2
    Return
    ClearErrors
    FileOpen $0 "$folder\package.id" r
    IfErrors skip
    FileRead $0 $marker
    FileClose $0
    StrCmp $marker "${PRODUCT}|$entry" 0 skip
    !insertmacro regularDirectory "$folder\openssh" skip
    ${If} $1 == "check"
        !macro unlocked filename
            ClearErrors
            IfFileExists "$folder\${filename}" 0 +4
            FileOpen $0 "$folder\${filename}" a
            IfErrors locked
            FileClose $0
        !macroend
        !insertmacro unlocked langate.exe
        !insertmacro unlocked langate-window.exe
        !insertmacro unlocked langatectl.exe
        !insertmacro unlocked langate-network-service.exe
        !insertmacro unlocked langate-engine.exe
        !macro checkOpenSsh name
            !insertmacro unlocked "openssh\${name}"
        !macroend
        !insertmacro openSshFiles checkOpenSsh
        Return
    ${EndIf}
    !macro removeOwned file
        IfFileExists "$folder\${file}" 0 +3
        Delete "$folder\${file}"
        IfFileExists "$folder\${file}" locked
    !macroend
    !insertmacro removeOwned langate.exe
    !insertmacro removeOwned "langate-window.exe"
    !insertmacro removeOwned "langatectl.exe"
    !insertmacro removeOwned "langate-network-service.exe"
    !insertmacro removeOwned "langate-engine.exe"
    !insertmacro removeOwned "wintun.dll"
    !insertmacro removeOwned "Packet.dll"
    !insertmacro removeOwned "WinDivert64.sys"
    !insertmacro removeOwned "WinDivert.dll"
    !insertmacro removeOwned "WinDivert-LICENSE.txt"
    !insertmacro removeOwned "manage-service.ps1"
    !insertmacro removeOwned "EasyTier-LICENSE.txt"
    !insertmacro removeOwned "Uninstall.exe"
    !insertmacro removeOwned "Inter-LICENSE.txt"
    !macro removeOpenSsh name
        !insertmacro removeOwned "openssh\${name}"
    !macroend
    !insertmacro openSshFiles removeOpenSsh
    RMDir "$folder\openssh"
    !insertmacro removeOwned "package.id"
    RMDir "$folder"
skip:
    Return
locked:
    FindClose $search
    SetErrorLevel 22
    Quit
FunctionEnd

Function un.walk
    FindFirst $search $entry "$packageRoot\packages\*"
loop:
    StrCmp $entry "" finish
    StrCmp $entry "." next
    StrCmp $entry ".." next
    Call un.package
next:
    FindNext $search $entry
    Goto loop
finish:
    FindClose $search
FunctionEnd

Function un.roots
    StrCpy $rootIndex 0
again:
    EnumRegValue $packageRoot HKLM "${ARP}\Roots" $rootIndex
    StrCmp $packageRoot "" done
    !insertmacro regularDirectory "$packageRoot" unsafe
    !insertmacro regularDirectory "$packageRoot\packages" unsafe
    Call un.walk
    ${If} $1 == "remove"
        RMDir "$packageRoot\packages"
        ReadRegDWORD $0 HKLM "${ARP}\Roots" "$packageRoot"
        ${If} $0 == 1
            RMDir "$packageRoot"
        ${EndIf}
    ${EndIf}
    IntOp $rootIndex $rootIndex + 1
    Goto again
unsafe:
    SetErrorLevel 2
    Quit
done:
FunctionEnd

Section Uninstall
    ReadRegStr $0 HKLM "${ARP}" "InstallLocation"
    ; Старый деинсталлятор не снимает регистрацию новой версии.
    ${If} $0 != "$INSTDIR"
        SetErrorLevel 2
        Quit
    ${EndIf}
    nsExec::ExecToStack '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$INSTDIR\manage-service.ps1" Remove "${PRODUCT}" "${TAG}"'
    Pop $0
    Pop $2
    StrCmp $0 0 +3
    SetErrorLevel 28
    Quit
    !insertmacro regularDirectory "${BASE}\bin" cliUnsafe
    !insertmacro regularDirectory "${BASE}\bin\langatectl.exe" cliUnsafe
    StrCpy $1 "check"
    Call un.roots
    Delete "${BASE}\bin\langatectl.exe"
    IfFileExists "${BASE}\bin\langatectl.exe" cliLocked 0
    RMDir "${BASE}\bin"
    StrCpy $1 "remove"
    Call un.roots
    RMDir "${BASE}\networks"
    RMDir "${BASE}"
    ReadRegStr $0 HKLM "${PROTO}\shell\open\command" ""
    ${If} $0 == '"$INSTDIR\langate.exe" "%1"'
        DeleteRegKey HKLM "${PROTO}"
    ${EndIf}
    !if "${PRODUCT}" == "Langate"
        ReadRegStr $0 HKLM "Software\Classes\uplink\shell\open\command" ""
        ${If} $0 == '"$INSTDIR\langate.exe" "%1"'
            DeleteRegKey HKLM "Software\Classes\uplink"
        ${EndIf}
    !endif
    Delete "$SMPROGRAMS\${PRODUCT}.lnk"
    DeleteRegKey HKLM "${ARP}"
    System::Call 'shell32::SHChangeNotify(i 0x08000000,i 0,p 0,p 0)'
    StrCmp $machineOnly 1 +2
    Call un.userCleanup
    SetErrorLevel 0
    Goto unDone
cliLocked:
    SetErrorLevel 22
    Quit
cliUnsafe:
    SetErrorLevel 2
unDone:
SectionEnd
