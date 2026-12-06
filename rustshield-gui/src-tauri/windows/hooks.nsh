; Windows can't replace or remove the engine while it runs, so stop it first.
; The app starts it again the next time it opens.

!macro NSIS_HOOK_PREINSTALL
  nsExec::Exec 'taskkill /F /IM rustshield-engine.exe'
  Pop $0
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::Exec 'taskkill /F /IM rustshield-engine.exe'
  Pop $0
!macroend
