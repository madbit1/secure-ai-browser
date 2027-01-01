; Register the app as a browser client so Windows Settings → Default apps
; lists "Secure AI Browser" for http/https/.htm/.html. SHCTX resolves to
; HKLM for all-users installs and HKCU for per-user installs.
!macro customInstall
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser" "" "Secure AI Browser"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\DefaultIcon" "" "$INSTDIR\Secure AI Browser.exe,0"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\shell\open\command" "" '"$INSTDIR\Secure AI Browser.exe"'
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities" "ApplicationName" "Secure AI Browser"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities" "ApplicationDescription" "Secure AI Browser"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities" "ApplicationIcon" "$INSTDIR\Secure AI Browser.exe,0"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities\StartMenu" "StartMenuInternet" "Secure AI Browser"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities\URLAssociations" "http" "SecureAIBrowserURL"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities\URLAssociations" "https" "SecureAIBrowserURL"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities\FileAssociations" ".htm" "SecureAIBrowserHTML"
  WriteRegStr SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities\FileAssociations" ".html" "SecureAIBrowserHTML"
  WriteRegStr SHCTX "Software\Classes\SecureAIBrowserURL" "" "Secure AI Browser URL"
  WriteRegStr SHCTX "Software\Classes\SecureAIBrowserURL" "FriendlyTypeName" "Secure AI Browser URL"
  WriteRegStr SHCTX "Software\Classes\SecureAIBrowserURL\shell\open\command" "" '"$INSTDIR\Secure AI Browser.exe" "%1"'
  WriteRegStr SHCTX "Software\Classes\SecureAIBrowserHTML" "" "Secure AI Browser HTML Document"
  WriteRegStr SHCTX "Software\Classes\SecureAIBrowserHTML\shell\open\command" "" '"$INSTDIR\Secure AI Browser.exe" "%1"'
  WriteRegStr SHCTX "Software\RegisteredApplications" "Secure AI Browser" "Software\Clients\StartMenuInternet\Secure AI Browser\Capabilities"
  ; Repair entry point next to the normal shortcut — runs cleanup+safe
  ; mode without needing the app (or a terminal, or Program Files digging)
  CreateShortcut "$SMPROGRAMS\Secure AI Browser\Secure AI Browser (Repair).lnk" "$INSTDIR\Secure AI Browser.exe" "--cleanup-cache --safe-mode"
!macroend

!macro customUnInstall
  Delete "$SMPROGRAMS\Secure AI Browser\Secure AI Browser (Repair).lnk"
  DeleteRegKey SHCTX "Software\Clients\StartMenuInternet\Secure AI Browser"
  DeleteRegKey SHCTX "Software\Classes\SecureAIBrowserURL"
  DeleteRegKey SHCTX "Software\Classes\SecureAIBrowserHTML"
  DeleteRegValue SHCTX "Software\RegisteredApplications" "Secure AI Browser"
!macroend
