# $UsnJrnl test data

`szechuan_windows_components_J.csv` — 1,000 rows of a **real** NTFS change journal,
converted with MFTECmd (`-f $J -m $MFT --csv`), from the "Stolen Szechuan Sauce"
Windows Server 2012 R2 domain controller in the DFIR Artifact Museum
(<https://github.com/AndrewRathbun/DFIRArtifactMuseum>, MIT license), as shipped
in MFTECmd's own test files.

Kept rows: the first 700 `*.ni.dll.aux` records (.NET native-image sidecars) and
the first 300 `*.cdxml` records (PowerShell module files) — Windows writing
hundreds of files of one uncommon extension during updates / a role install,
which an earlier version reported as "mass file encryption". `SourceFile` is
replaced by `$J`. The header is that MFTECmd version's (no `ParentPath` column).
