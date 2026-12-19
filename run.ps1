# Windows Gate without installing: nothing stays on the PC, and it leaves the gate when you quit.
#   irm https://raw.githubusercontent.com/louietyj/windows-gate/main/run.ps1 | iex
& ([scriptblock]::Create((Invoke-RestMethod "https://raw.githubusercontent.com/louietyj/windows-gate/main/install.ps1"))) -Portable
