$ErrorActionPreference='SilentlyContinue';$ProgressPreference='SilentlyContinue'
function Leggi-Chiave($p,$n){try{[int64](Get-ItemProperty "HKLM:\$p" $n -EA Stop).$n}catch{$null}}
$s='SYSTEM\CurrentControlSet\';$v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$o=@{computer=$env:COMPUTERNAME;sistema=$v.ProductName;build="$($v.CurrentBuild)";ubr="$($v.UBR)"
ldap=Leggi-Chiave ($s+'Services\NTDS\Parameters') LDAPServerIntegrity
canale=Leggi-Chiave ($s+'Services\NTDS\Parameters') LdapEnforceChannelBinding
lm=Leggi-Chiave ($s+'Control\Lsa') LmCompatibilityLevel
wdigest=Leggi-Chiave ($s+'Control\SecurityProviders\WDigest') UseLogonCredential
smb=Leggi-Chiave ($s+'Services\LanmanServer\Parameters') RequireSecuritySignature}
$x=(Get-SmbServerConfiguration).RequireSecuritySignature;if($x -ne $null){$o.smb=[int64][bool]$x}
$x=Get-HotFix|?{$_.InstalledOn}|sort InstalledOn|select -Last 1
if($x){$o.agg=$x.InstalledOn.ToString('yyyy-MM-dd');$o.kb=$x.HotFixID}
$x=Get-Service Spooler;if($x){$o.stampa=[bool]($x.Status -eq 'Running')}
$o.audit=@(auditpol /get /category:* /r|?{$_ -match '\{0CCE92(35|37|3B|3C|15|3F|42)-'}|%{$c=$_.Split(',');"$($c[3].Substring(1,8))=$($c[4])"})
$r=(Get-ItemProperty ('HKLM:\'+$s+'Services\Netlogon\Parameters')).SysVol
$o.sysvol=$false;if($r -and (Test-Path "$r\*\Policies")){$o.sysvol=$true
$o.file=@(Get-ChildItem "$r\*\Policies" -Recurse -Include Groups.xml,Services.xml,ScheduledTasks.xml,DataSources.xml,Printers.xml,Drives.xml|?{Select-String -Path $_.FullName -Pattern 'cpassword="[^"]+"' -Quiet}|select -First 50|%{$_.FullName.Substring($r.Length)})}
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($o|ConvertTo-Json -Compress -Depth 3)))
