; NSIS installer hooks for Password Security Lab
; Creates desktop shortcut + Start Menu folder/shortcut for the current user.

!macro NSIS_HOOK_POSTINSTALL
  SetShellVarContext current

  ; Desktop shortcut
  CreateShortCut "$DESKTOP\Password Security Lab.lnk" \
    "$INSTDIR\Password Security Lab.exe" \
    "" \
    "$INSTDIR\Password Security Lab.exe" 0 \
    SW_SHOWNORMAL \
    "" \
    "Parola Guvenligi Egitim ve Simulasyon Platformu"

  ; Start Menu shortcut (under "Password Security Lab" folder)
  CreateDirectory "$SMPROGRAMS\Password Security Lab"
  CreateShortCut "$SMPROGRAMS\Password Security Lab\Password Security Lab.lnk" \
    "$INSTDIR\Password Security Lab.exe" \
    "" \
    "$INSTDIR\Password Security Lab.exe" 0 \
    SW_SHOWNORMAL \
    "" \
    "Parola Guvenligi Egitim ve Simulasyon Platformu"

  ; Uninstall shortcut in Start Menu folder
  CreateShortCut "$SMPROGRAMS\Password Security Lab\Uninstall.lnk" \
    "$INSTDIR\uninstall.exe" \
    "" \
    "$INSTDIR\uninstall.exe" 0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  SetShellVarContext current

  ; Remove desktop shortcut
  Delete "$DESKTOP\Password Security Lab.lnk"

  ; Remove Start Menu folder + shortcuts
  Delete "$SMPROGRAMS\Password Security Lab\Password Security Lab.lnk"
  Delete "$SMPROGRAMS\Password Security Lab\Uninstall.lnk"
  RMDir "$SMPROGRAMS\Password Security Lab"
!macroend
