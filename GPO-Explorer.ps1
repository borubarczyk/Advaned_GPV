<#
.SYNOPSIS
    GPO Explorer – przeglądarka zasad grupy tylko do odczytu: znajduje GPO po GUID i pokazuje wszystko, co o nim wiadomo.

.DESCRIPTION
    Bez parametrów otwiera okno w stylu Domain Ops / Helpdesk Tools. Z GUID-em wypisuje raport w konsoli.
    Dane czyta wprost z Active Directory (LDAP) i SYSVOL, więc nie potrzebuje RSAT ani konsoli GPMC.
    Program niczego nie zmienia w domenie: nie zawiera żadnego zapisu do AD ani SYSVOL.

.PARAMETER Identity
    GUID w dowolnym zapisie (z klamrami, bez myślników, fragment, ścieżka SYSVOL, tekst z dziennika zdarzeń) albo nazwa GPO.
.PARAMETER Gui
    Otwiera okno od razu na podanym GPO.
.PARAMETER List
    Wypisuje wszystkie GPO.
.PARAMETER Find
    Szuka tekstu w ustawieniach wszystkich GPO.
.PARAMETER FindPolicy
    Szuka po nazwie wśród wszystkich zasad z szablonów ADMX, także nieskonfigurowanych, i pokazuje, które GPO je ustawiają.
.PARAMETER Path
    Praca bez domeny: kopia zapasowa GPMC, folder jednego GPO albo skopiowany folder Policies.
.PARAMETER HtmlReport
    Zapisuje raport znalezionego GPO do pliku HTML.
.PARAMETER JsonReport
    Zapisuje komplet danych GPO do pliku JSON.
.PARAMETER PassThru
    Zwraca obiekt zamiast tekstu.
.PARAMETER Domain
    Inna domena niż domena komputera.
.PARAMETER Server
    Konkretny kontroler domeny.
.PARAMETER AdmxPath
    Folder szablonów ADMX. Domyślnie magazyn centralny domeny, a potem szablony tego komputera.

.EXAMPLE
    .\GPO-Explorer.ps1
.EXAMPLE
    .\GPO-Explorer.ps1 31B2F340-016D-11D2-945F-00C04FB984F9
.EXAMPLE
    .\GPO-Explorer.ps1 '{31B2F340-016D-11D2-945F-00C04FB984F9}' -HtmlReport C:\Temp\gpo.html
.EXAMPLE
    .\GPO-Explorer.ps1 -Find WindowsUpdate

.NOTES
    Windows PowerShell 5.1 albo PowerShell 7 w systemie Windows.
    Plik musi zostać zapisany jako UTF-8 z BOM (polskie znaki w Windows PowerShell 5.1).
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Identity = '',
    [switch]$Gui,
    [switch]$List,
    [string]$Find = '',
    [string]$FindPolicy = '',
    [string]$Path = '',
    [string]$HtmlReport = '',
    [string]$JsonReport = '',
    [switch]$PassThru,
    [string]$Domain = '',
    [string]$Server = '',
    [string]$AdmxPath = ''
)

$ErrorActionPreference = 'Stop'
$script:AppVersion = '1.1'

#region Silnik odczytu GPO (tylko odczyt: LDAP i pliki SYSVOL; bez RSAT)
# Cały silnik jest jednym blokiem skryptu: ten sam kod działa w konsoli i w wątku roboczym okna.
$script:EngineSource = {
    $script:Ctx = $null                                   # połączenie z domeną (Connect-GpoDomain)
    $script:SidCache = @{}
    $script:Admx = $null                                  # indeks szablonów ADMX
    $script:GuidPattern = '[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}'

    # Rozszerzenia klienta (CSE) - także po to, by rozpoznać GUID z dziennika zdarzeń, który nie jest identyfikatorem GPO
    $script:CseNames = @{
        '35378EAC-683F-11D2-A89A-00C04FBBCFA2' = 'Rejestr (szablony administracyjne)'
        '827D319E-6EAC-11D2-A4EA-00C04F79F83A' = 'Zabezpieczenia'
        '42B5FAAE-6536-11D2-AE5A-0000F87571E3' = 'Skrypty'
        '25537BA6-77A8-11D2-9B6C-0000F8080861' = 'Przekierowanie folderów'
        'C6DC5466-785A-11D2-84D0-00C04FB169F7' = 'Instalacja oprogramowania'
        '3610EDA5-77EF-11D2-8DC5-00C04FA31A66' = 'Przydziały dysku'
        '426031C0-0B47-4852-B0CA-AC3D37BFCB39' = 'Harmonogram pakietów QoS'
        'A2E30F80-D7DE-11D2-BBDE-00C04F86AE3B' = 'Internet Explorer (konserwacja)'
        'B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A' = 'Odzyskiwanie EFS'
        'E437BC1C-AA7D-11D2-A382-00C04F991E27' = 'Zabezpieczenia IP (IPsec)'
        '0ACDD40C-75AC-47AB-BAA0-BF6DE7E7FE63' = 'Sieci bezprzewodowe'
        'B587E2B1-4D59-4E7E-AED9-22B9DF11D053' = 'Sieci przewodowe (802.3)'
        'F3CCC681-B74C-4060-9F26-CD84525DCA2A' = 'Zaawansowane zasady inspekcji'
        '4CFB60C1-FAA6-47F1-89AA-0B18730C9FD3' = 'Strefy internetowe'
        '3060E8CE-7020-11D2-842D-00C04FA372D4' = 'Usługi instalacji zdalnej (RIS)'
        'FB2CA36D-0B40-4307-821B-A13B252DE56C' = 'QoS oparte na zasadach'
        '8A28E2C5-8D06-49A4-A08C-632DAA493E17' = 'Drukarki wdrożone'
        'CDEAFC3D-948D-49DD-AB12-E578BA4AF7AA' = 'TCP/IP'
        '16BE69FA-4209-4250-88CB-716CF41954E0' = 'Centralne zasady dostępu'
        'D76B9641-3288-4F75-942D-087DE603E3EA' = 'LAPS (starszy, AdmPwd)'
        'F312195E-3D9D-447A-A3F5-08DFFA24735E' = 'Zabezpieczenia oparte na wirtualizacji'
        'FC491EF1-C4AA-4CE1-B329-414B101DB823' = 'Integralność kodu (WDAC)'
        '0E28E245-9368-4853-AD84-6DA3BA35BB75' = 'Preferencje: zmienne środowiskowe'
        '17D89FEC-5C44-4972-B12D-241CAEF74509' = 'Preferencje: użytkownicy i grupy lokalne'
        '1A6364EB-776B-4120-ADE1-B63A406A76B5' = 'Preferencje: urządzenia'
        '3A0DBA37-F8B2-4356-83DE-3E90BD5C261F' = 'Preferencje: opcje sieci'
        '5794DAFD-BE60-433F-88A2-1A31939AC01F' = 'Preferencje: mapowania dysków'
        '6232C319-91AC-4931-9385-E70C2B099F0E' = 'Preferencje: foldery'
        '6A4C88C6-C502-4F74-8F60-2CB23EDC24E2' = 'Preferencje: udziały sieciowe'
        '7150F9BF-48AD-4DA4-A49C-29EF4A8369BA' = 'Preferencje: pliki'
        '74EE6C03-5363-4554-B161-627540339CAB' = 'Preferencje: pliki INI'
        '91FBB303-0CD5-4055-BF42-E512A681B325' = 'Preferencje: usługi'
        'A3F3E39B-5D83-4940-B954-28315B82F0A8' = 'Preferencje: opcje folderów'
        'AADCED64-746C-4633-A97C-D61349046527' = 'Preferencje: zaplanowane zadania'
        'B087BE9D-ED37-454F-AF9C-04291E351182' = 'Preferencje: rejestr'
        'BC75B1ED-5833-4858-9BB8-CBF0B166DF9D' = 'Preferencje: drukarki'
        'C418DD9D-0D14-4EFB-8FBF-CFE535C8FAC7' = 'Preferencje: skróty'
        'E47248BA-94CC-49C4-BBB5-9EB7F05183D0' = 'Preferencje: ustawienia internetowe'
        'E4F48E54-F38D-4884-BFB9-D4D2E5729C18' = 'Preferencje: menu Start'
        'E5094040-C46C-4115-B030-04FB2E545B00' = 'Preferencje: opcje regionalne'
        'E62688F0-25FD-4C90-BFF5-F508B9D2E31F' = 'Preferencje: opcje zasilania'
        'F9C77450-3A41-477E-9310-9ACD617BD9E3' = 'Preferencje: aplikacje'
    }

    function Set-EngineStatus([string]$Text) {
        # W oknie: tekst przy pasku postępu (współdzielony z wątkiem interfejsu)
        if ($global:GpoSync) { $global:GpoSync.Status = $Text }
        Write-Verbose $Text
    }

    #region Identyfikatory
    function Get-GuidFromText([string]$Text) {
        # GUID z dowolnego tekstu: z klamrami i bez, 32 znaki bez myślników, ścieżka SYSVOL, DN, wpis dziennika
        $m = [regex]::Match([string]$Text, $script:GuidPattern)
        if ($m.Success) { return $m.Value.ToUpperInvariant() }
        $m = [regex]::Match([string]$Text, '(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])')
        if ($m.Success) { return ([guid]$m.Value).ToString().ToUpperInvariant() }
        return ''
    }

    function Resolve-SidName([string]$Sid) {
        if ($Sid -notmatch '^S-1-') { return $Sid }
        if (-not $script:SidCache.ContainsKey($Sid)) {
            $name = $Sid
            try { $name = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
            $script:SidCache[$Sid] = $name
        }
        return $script:SidCache[$Sid]
    }

    function Resolve-SidList([string]$Text) {
        # «*S-1-5-32-544,DOMENA\grupa» -> nazwy
        return ((@($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } | ForEach-Object { Resolve-SidName ($_ -replace '^\*', '') })) -join ', ')
    }
    #endregion

    #region Active Directory (LDAP)
    function Connect-GpoDomain {
        param([string]$Domain = '', [string]$Server = '')
        $prefix = if ($Server) { "$Server/" } elseif ($Domain) { "$Domain/" } else { '' }
        Set-EngineStatus 'Łączenie z domeną…'
        try {
            $dse = New-Object System.DirectoryServices.DirectoryEntry("LDAP://${prefix}RootDSE")
            $root = [string]$dse.Properties['defaultNamingContext'].Value
            $config = [string]$dse.Properties['configurationNamingContext'].Value
            $dc = [string]$dse.Properties['dnsHostName'].Value
        }
        catch { throw "Brak połączenia z domeną: $($_.Exception.Message)" }
        if (-not $root) { throw 'Brak połączenia z domeną – komputer spoza domeny albo kontroler jest niedostępny.' }
        # Wszystkie odczyty (LDAP i SYSVOL) z jednego kontrolera: inaczej opóźnienie replikacji wyglądałoby jak niezgodność wersji
        if (-not $Server) { $prefix = "$dc/" }
        $dns = (@([regex]::Matches($root, '(?i)DC=([^,]+)') | ForEach-Object { $_.Groups[1].Value })) -join '.'
        $script:Ctx = @{ Prefix = $prefix; Root = $root; Config = $config; Dc = $dc; Dns = $dns; Sysvol = "\\$dc\SYSVOL\$dns\Policies" }
        return $script:Ctx
    }

    function Search-Ldap {
        param([string]$Base, [string]$Filter, [string[]]$Properties, [string]$Scope = 'Subtree', [switch]$Security)
        $entry = New-Object System.DirectoryServices.DirectoryEntry("LDAP://$($script:Ctx.Prefix)$($Base -replace '/', '\/')")
        $ds = New-Object System.DirectoryServices.DirectorySearcher($entry, $Filter, $Properties)
        $ds.SearchScope = $Scope
        $ds.PageSize = 500
        if ($Security) { $ds.SecurityMasks = [System.DirectoryServices.SecurityMasks]'Owner,Group,Dacl' }
        $found = $ds.FindAll()
        try { foreach ($r in $found) { $r } }
        finally { $found.Dispose(); $ds.Dispose(); $entry.Dispose() }
    }

    function Get-LdapValue($Result, [string]$Name) {
        $v = $Result.Properties[$Name.ToLowerInvariant()]
        if ($null -ne $v -and $v.Count) { return $v[0] }
        return $null
    }

    function ConvertFrom-GpLink([string]$Value) {
        # Ostatni wpis gPLink ma kolejność 1 (najwyższe pierwszeństwo w tej lokalizacji)
        $all = @([regex]::Matches([string]$Value, '\[LDAP://([^;\]]+);(\d+)\]'))
        for ($i = 0; $i -lt $all.Count; $i++) {
            $opt = [int]$all[$i].Groups[2].Value
            [pscustomobject]@{ GpoDn = $all[$i].Groups[1].Value; Order = $all.Count - $i; Enabled = -not ($opt -band 1); Enforced = [bool]($opt -band 2) }
        }
    }

    function Get-GpoLinkMap {
        # Wszystkie linki domeny, OU i lokacji: DN obiektu GPO (małe litery) -> lista linków
        $map = @{}
        $props = 'distinguishedName', 'name', 'gPLink', 'gPOptions', 'objectClass'
        $places = @(Search-Ldap -Base $script:Ctx.Root -Filter '(gPLink=*)' -Properties $props)
        try { $places += @(Search-Ldap -Base "CN=Sites,$($script:Ctx.Config)" -Filter '(gPLink=*)' -Properties $props) }
        catch { Write-Verbose "Lokacje: $($_.Exception.Message)" }
        foreach ($p in $places) {
            $class = @($p.Properties['objectclass'])[-1]
            $kind = switch ($class) { 'domainDNS' { 'Domena' } 'site' { 'Lokacja' } 'organizationalUnit' { 'OU' } default { 'Kontener' } }
            foreach ($l in @(ConvertFrom-GpLink (Get-LdapValue $p 'gPLink'))) {
                $key = $l.GpoDn.ToLowerInvariant()
                if (-not $map.ContainsKey($key)) { $map[$key] = New-Object System.Collections.ArrayList }
                [void]$map[$key].Add([pscustomobject]@{
                        Location = [string](Get-LdapValue $p 'name'); Kind = $kind; Order = $l.Order; Enabled = $l.Enabled; Enforced = $l.Enforced
                        BlockInheritance = [bool]([int](Get-LdapValue $p 'gPOptions') -band 1); Dn = [string](Get-LdapValue $p 'distinguishedName')
                    })
            }
        }
        return $map
    }

    function ConvertFrom-GpoAcl([byte[]]$Bytes) {
        # Uprawnienia zebrane na tożsamość, tak jak pokazuje je karta Delegowanie w GPMC
        $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
        $sd.SetSecurityDescriptorBinaryForm($Bytes)
        $sidType = [System.Security.Principal.SecurityIdentifier]
        $map = [ordered]@{}
        foreach ($r in $sd.GetAccessRules($true, $true, $sidType)) {
            if ($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            $key = '{0}|{1}' -f $r.IdentityReference.Value, $r.AccessControlType
            if (-not $map.Contains($key)) { $map[$key] = @{ Sid = $r.IdentityReference.Value; Type = [string]$r.AccessControlType; Read = $false; Apply = $false; Edit = $false; Full = $false; Inherited = $true } }
            $e = $map[$key]
            $mask = [int]$r.ActiveDirectoryRights
            $any = ($r.ObjectType -eq [guid]::Empty)
            if (($mask -band 0xF01FF) -eq 0xF01FF) { $e.Full = $e.Read = $e.Edit = $true }
            if (($mask -band 0x10) -and $any) { $e.Read = $true }
            if ((($mask -band 0x20) -and $any) -or ($mask -band 0xC0000)) { $e.Edit = $true }
            if (($mask -band 0x100) -and ($any -or [string]$r.ObjectType -eq 'edacfd8f-ffb3-11d1-b41d-00a0c968f939')) { $e.Apply = $true }
            if (-not $r.IsInherited) { $e.Inherited = $false }
        }
        $rows = foreach ($e in $map.Values) {
            $rights = @()
            if ($e.Full) { $rights += 'Pełna kontrola' } elseif ($e.Edit) { $rights += 'Edycja' }
            if ($e.Read -and -not $e.Edit) { $rights += 'Odczyt' }
            if ($e.Apply) { $rights += 'Stosowanie zasad' }
            if (-not $rights.Count) { $rights += 'Specjalne' }
            [pscustomobject]@{ Name = (Resolve-SidName $e.Sid); Sid = $e.Sid; Deny = ($e.Type -eq 'Deny'); Rights = ($rights -join ', '); Read = $e.Read; Apply = $e.Apply; Edit = $e.Edit; Inherited = $e.Inherited }
        }
        $owner = ''
        try { $owner = Resolve-SidName $sd.GetOwner($sidType).Value } catch { }
        return @{ Owner = $owner; Rows = @($rows) }
    }

    function New-GpoRecord {
        return [pscustomobject]@{
            Name = ''; Guid = ''; Domain = ''; Dn = ''; Source = 'AD'; Folder = ''; Created = $null; Changed = $null; Flags = 0; Status = ''
            Owner = ''; Comment = ''; ComputerVersion = 0; UserVersion = 0; SysvolComputerVersion = $null; SysvolUserVersion = $null
            WmiFilter = $null; Extensions = @(); Links = @(); Permissions = @(); Settings = @(); Files = @(); Issues = @()
        }
    }

    function Get-GpoStatusText([int]$Flags) {
        switch ($Flags -band 3) { 0 { 'Włączony' } 1 { 'Część użytkownika wyłączona' } 2 { 'Część komputera wyłączona' } 3 { 'Wyłączony' } }
    }

    function ConvertTo-GpoRecord($Result) {
        $g = New-GpoRecord
        $g.Guid = ([string](Get-LdapValue $Result 'name')).Trim('{}').ToUpperInvariant()
        $g.Name = [string](Get-LdapValue $Result 'displayName')
        $g.Domain = $script:Ctx.Dns
        $g.Dn = [string](Get-LdapValue $Result 'distinguishedName')
        # Folder z tego samego kontrolera co LDAP, a nie ścieżka DFS z gPCFileSysPath
        $g.Folder = Join-Path $script:Ctx.Sysvol "{$($g.Guid)}"
        # Katalog podaje czas UTC
        foreach ($p in @(@('Created', 'whenCreated'), @('Changed', 'whenChanged'))) { $d = Get-LdapValue $Result $p[1]; if ($d) { $g.($p[0]) = ([datetime]$d).ToLocalTime() } }
        $g.Flags = [int](Get-LdapValue $Result 'flags')
        $g.Status = Get-GpoStatusText $g.Flags
        $v = [int](Get-LdapValue $Result 'versionNumber')
        $g.ComputerVersion = $v -band 0xFFFF
        $g.UserVersion = ($v -shr 16) -band 0xFFFF
        return $g
    }

    $script:GpoProps = 'name', 'displayName', 'distinguishedName', 'whenCreated', 'whenChanged', 'flags', 'versionNumber', 'gPCWQLFilter', 'gPCMachineExtensionNames', 'gPCUserExtensionNames'

    function Get-GpoList {
        # Lekki spis wszystkich GPO domeny z liczbą linków
        Set-EngineStatus 'Wczytywanie listy GPO…'
        $links = Get-GpoLinkMap
        foreach ($r in @(Search-Ldap -Base "CN=Policies,CN=System,$($script:Ctx.Root)" -Filter '(objectClass=groupPolicyContainer)' -Properties $script:GpoProps -Scope OneLevel)) {
            $g = ConvertTo-GpoRecord $r
            $key = $g.Dn.ToLowerInvariant()
            if ($links.ContainsKey($key)) { $g.Links = @($links[$key]) }
            $g
        }
    }

    function Get-WmiFilterInfo([string]$Reference) {
        $id = Get-GuidFromText $Reference
        if (-not $id) { return $null }
        $info = [pscustomobject]@{ Id = $id; Name = ''; Description = ''; Query = ''; Missing = $true }
        $r = @(Search-Ldap -Base "CN=SOM,CN=WMIPolicy,CN=System,$($script:Ctx.Root)" -Filter "(&(objectClass=msWMI-Som)(msWMI-ID={$id}))" -Properties 'msWMI-Name', 'msWMI-Parm1', 'msWMI-Parm2')
        if ($r.Count) {
            $info.Missing = $false
            $info.Name = [string](Get-LdapValue $r[0] 'msWMI-Name')
            $info.Description = [string](Get-LdapValue $r[0] 'msWMI-Parm1')
            $info.Query = ConvertFrom-WmiQuery ([string](Get-LdapValue $r[0] 'msWMI-Parm2'))
        }
        return $info
    }

    function ConvertFrom-WmiQuery([string]$Text) {
        # «1;3;10;61;WQL;root\CIMv2;select ...;» -> [root\CIMv2] select ...
        $m = @([regex]::Matches($Text, '(?s)WQL;([^;]*);(.*?);(?=\s*\d+;\d+;\d+;WQL;|\s*$)'))
        if (-not $m.Count) { return $Text }
        return ((@($m | ForEach-Object { '[{0}] {1}' -f $_.Groups[1].Value, $_.Groups[2].Value })) -join "`n")
    }

    function Find-Gpo {
        # GUID (także fragment, ścieżka lub DN) albo nazwa -> rekordy z listy; przy braku trafienia - wyjaśnienie, czym jest GUID
        param([string]$Identity, $List)
        $guid = Get-GuidFromText $Identity
        if ($guid) { return @($List | Where-Object { $_.Guid -eq $guid }) }
        $t = $Identity.Trim().Trim('{}')
        $exact = @($List | Where-Object { $_.Name -eq $t })
        if ($exact.Count) { return $exact }
        return @($List | Where-Object { $_.Name.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or $_.Guid.IndexOf($t, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    }

    function Get-UnknownGuidInfo([string]$Identity) {
        # GUID spoza listy GPO: rozszerzenie klienta, filtr WMI, osierocony folder SYSVOL, dowolny obiekt AD
        $guid = Get-GuidFromText $Identity
        if (-not $guid) { return @{ Text = "Nie znaleziono GPO pasującego do «$Identity»."; Folder = '' } }
        if ($script:CseNames.ContainsKey($guid)) { return @{ Text = "{$guid} to rozszerzenie klienta zasad grupy (CSE): $($script:CseNames[$guid]) – nie identyfikator GPO."; Folder = '' } }
        if ($script:Ctx) {
            $folder = Join-Path $script:Ctx.Sysvol "{$guid}"
            if (Test-Path -LiteralPath $folder) { return @{ Text = "GPO {$guid} nie istnieje w AD, ale w SYSVOL został jego folder (osierocony)."; Folder = $folder } }
            try {
                $w = Get-WmiFilterInfo $guid
                if ($w -and -not $w.Missing) { return @{ Text = "{$guid} to filtr WMI «$($w.Name)» – nie identyfikator GPO."; Folder = '' } }
            }
            catch { Write-Verbose $_.Exception.Message }
            $bytes = (@(([guid]$guid).ToByteArray() | ForEach-Object { '\{0:x2}' -f $_ })) -join ''
            $o = @(Search-Ldap -Base $script:Ctx.Root -Filter "(objectGUID=$bytes)" -Properties 'distinguishedName')
            if ($o.Count) { return @{ Text = "{$guid} to objectGUID obiektu AD: $(Get-LdapValue $o[0] 'distinguishedName')"; Folder = '' } }
        }
        return @{ Text = "Nie znaleziono GPO {$guid} – może być usunięty albo pochodzić z innej domeny."; Folder = '' }
    }

    function Get-GpoDetail {
        # Pełny odczyt jednego GPO z AD i SYSVOL
        param([string]$Guid)
        Set-EngineStatus 'Odczyt GPO z Active Directory…'
        $base = "CN=Policies,CN=System,$($script:Ctx.Root)"
        $r = @(Search-Ldap -Base $base -Filter "(&(objectClass=groupPolicyContainer)(name={$Guid}))" -Properties ($script:GpoProps + 'nTSecurityDescriptor') -Scope OneLevel -Security)
        if (-not $r.Count) { throw "GPO {$Guid} nie istnieje w domenie $($script:Ctx.Dns)." }
        $g = ConvertTo-GpoRecord $r[0]
        $errors = New-Object System.Collections.ArrayList
        $map = Get-GpoLinkMap
        if ($map.ContainsKey($g.Dn.ToLowerInvariant())) { $g.Links = @($map[$g.Dn.ToLowerInvariant()] | Sort-Object Kind, Location) }
        $aclRead = $false
        try {
            $acl = ConvertFrom-GpoAcl ([byte[]](Get-LdapValue $r[0] 'nTSecurityDescriptor'))
            $g.Owner = $acl.Owner; $g.Permissions = $acl.Rows; $aclRead = $true
        }
        catch { [void]$errors.Add("Uprawnienia: $($_.Exception.Message)") }
        try { $g.WmiFilter = Get-WmiFilterInfo ([string](Get-LdapValue $r[0] 'gPCWQLFilter')) }
        catch { [void]$errors.Add("Filtr WMI: $($_.Exception.Message)") }
        $g.Extensions = @(foreach ($side in @(@('Komputer', 'gPCMachineExtensionNames'), @('Użytkownik', 'gPCUserExtensionNames'))) {
                foreach ($m in [regex]::Matches([string](Get-LdapValue $r[0] $side[1]), "\[\{($script:GuidPattern)\}")) {
                    $id = $m.Groups[1].Value.ToUpperInvariant()
                    if ($id -eq '00000000-0000-0000-0000-000000000000') { continue }   # znacznik narzędzi preferencji, nie CSE
                    [pscustomobject]@{ Scope = $side[0]; Guid = $id; Name = $(if ($script:CseNames.ContainsKey($id)) { $script:CseNames[$id] } else { 'Nieznane rozszerzenie' }) }
                }
            })
        $sysvolOk = Test-Path -LiteralPath $script:Ctx.Sysvol
        if ($sysvolOk -and (Test-Path -LiteralPath $g.Folder)) { Import-GpoFolder -Gpo $g -Errors $errors }
        try { $g.Settings = @($g.Settings) + @(Get-GpoAdSettings $g.Dn) }
        catch { [void]$errors.Add("Obiekty zasad w AD: $($_.Exception.Message)") }
        $g.Issues = @(Get-GpoIssues -Gpo $g -Errors $errors -SysvolReachable $sysvolOk -AclRead $aclRead)
        return $g
    }

    function Get-GpoAdSettings([string]$Dn) {
        # Ustawienia trzymane w AD pod obiektem GPO: pakiety, drukarki wdrożone, sieci Wi-Fi i 802.3
        $filter = '(|(objectClass=packageRegistration)(objectClass=msPrint-ConnectionPolicy)(objectClass=ms-net-ieee-80211-GroupPolicy)(objectClass=ms-net-ieee-8023-GroupPolicy)(objectClass=msieee80211-Policy))'
        foreach ($r in @(Search-Ldap -Base $Dn -Filter $filter -Properties 'name', 'displayName', 'objectClass', 'distinguishedName', 'packageName', 'msiFileList', 'uNCName', 'versionNumberHi', 'versionNumberLo')) {
            $odn = [string](Get-LdapValue $r 'distinguishedName')
            $scope = if ($odn -match '(?i)CN=User,CN=\{') { 'Użytkownik' } else { 'Komputer' }
            $class = [string]@($r.Properties['objectclass'])[-1]
            $name = @('packageName', 'displayName', 'name' | ForEach-Object { [string](Get-LdapValue $r $_) } | Where-Object { $_ })[0]
            switch -Regex ($class) {
                'packageRegistration' {
                    $files = @($r.Properties['msifilelist'] | ForEach-Object { ([string]$_) -replace '^\d+:', '' }) -join "`n"
                    New-Setting $scope 'Instalacja oprogramowania' $name $(if ($scope -eq 'Komputer') { 'Przypisany' } else { 'Przypisany lub opublikowany' }) ("Wersja {0}.{1}`n{2}" -f (Get-LdapValue $r 'versionNumberHi'), (Get-LdapValue $r 'versionNumberLo'), $files) $odn
                }
                'msPrint' { New-Setting $scope 'Drukarki wdrożone' $name 'Wdrożona' ([string](Get-LdapValue $r 'uNCName')) $odn }
                default { New-Setting $scope 'Sieci bezprzewodowe i przewodowe' $name 'Zdefiniowano' $class $odn }
            }
        }
    }
    #endregion

    #region Szablony administracyjne (ADMX / ADML)
    function Read-XmlFile([string]$Path) {
        # Bez resolvera: plik z SYSVOL nie może wskazać zewnętrznych encji
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try { $doc.Load($stream) } finally { $stream.Dispose() }
        return , $doc
    }

    function Get-XmlChild($Node, [string]$Name) {
        if ($Node) { foreach ($c in $Node.ChildNodes) { if ($c.LocalName -eq $Name) { return $c } } }
        return $null
    }

    function Get-AdmxValue($Node) {
        # <enabledValue><decimal value="1"/></enabledValue> -> '1'; <delete/> -> '<delete>'
        if (-not $Node) { return $null }
        foreach ($c in $Node.ChildNodes) {
            switch ($c.LocalName) {
                'decimal' { return $c.GetAttribute('value') }
                'longDecimal' { return $c.GetAttribute('value') }
                'string' { return $c.InnerText }
                'delete' { return '<delete>' }
            }
        }
        return $null
    }

    function Add-AdmxRef([hashtable]$Table, [string]$Key, $Ref) {
        [void]$Ref.Policy.Keys.Add(($Key -replace '\|', ' ! '))
        $k = $Key.ToLowerInvariant()
        if (-not $Table.ContainsKey($k)) { $Table[$k] = New-Object System.Collections.ArrayList }
        [void]$Table[$k].Add($Ref)
    }

    function Import-AdmxIndex {
        # Indeks «klucz|wartość» -> zasady. Magazyn centralny domeny, a gdy go nie ma - szablony tego komputera.
        param([string]$Path = '', [string]$Language = '')
        if (-not $Path) {
            $central = if ($script:Ctx) { Join-Path $script:Ctx.Sysvol 'PolicyDefinitions' } else { '' }
            if ($central -and (Test-Path -LiteralPath $central)) { $Path = $central }
            elseif ($env:windir) { $Path = Join-Path $env:windir 'PolicyDefinitions' }
        }
        $key = "$Path|$Language"
        if ($script:Admx -and $script:Admx.Key -eq $key) { return }
        $script:Admx = @{ Key = $key; Path = $Path; Values = @{}; Lists = @{}; Cats = @{}; Policies = New-Object System.Collections.ArrayList; Catalog = $null; Errors = New-Object System.Collections.ArrayList; Languages = @(@($Language, (Get-UICulture).Name, 'en-US') | Where-Object { $_ } | Select-Object -Unique) }
        if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
        $files = @(Get-ChildItem -LiteralPath $Path -Filter '*.admx' -File)
        $n = 0
        foreach ($f in $files) {
            $n++
            if ($n % 10 -eq 1) { Set-EngineStatus ('Wczytywanie szablonów ADMX… {0}/{1}' -f $n, $files.Count) }
            try { Import-AdmxFile $f }
            catch { [void]$script:Admx.Errors.Add("$($f.Name): $($_.Exception.Message)") }
        }
    }

    function Import-AdmxFile($File) {
        $root = (Read-XmlFile $File.FullName).DocumentElement
        $a = @{ File = $File; Strings = $null; Labels = $null; Prefix = @{}; Namespace = '' }
        foreach ($n in (Get-XmlChild $root 'policyNamespaces').ChildNodes) {
            if ($n.LocalName -eq 'target') { $a.Namespace = $n.GetAttribute('namespace') }
            if ($n.LocalName -in 'target', 'using') { $a.Prefix[$n.GetAttribute('prefix')] = $n.GetAttribute('namespace') }
        }
        $catNode = Get-XmlChild $root 'categories'
        if ($catNode) {
            foreach ($c in $catNode.ChildNodes) {
                if ($c.LocalName -ne 'category') { continue }
                $parent = Get-XmlChild $c 'parentCategory'
                $script:Admx.Cats["$($a.Namespace):$($c.GetAttribute('name'))"] = @{ File = $a; Display = $c.GetAttribute('displayName'); Parent = $(if ($parent) { Get-AdmxRefKey $a $parent.GetAttribute('ref') } else { '' }) }
            }
        }
        $policies = Get-XmlChild $root 'policies'
        if (-not $policies) { return }
        foreach ($p in $policies.ChildNodes) {
            if ($p.LocalName -ne 'policy') { continue }
            $parent = Get-XmlChild $p 'parentCategory'
            $pol = @{ File = $a; Id = $p.GetAttribute('name'); Class = $p.GetAttribute('class'); Display = $p.GetAttribute('displayName'); Explain = $p.GetAttribute('explainText'); Presentation = $p.GetAttribute('presentation')
                Category = $(if ($parent) { Get-AdmxRefKey $a $parent.GetAttribute('ref') } else { '' }); On = Get-AdmxValue (Get-XmlChild $p 'enabledValue'); Off = Get-AdmxValue (Get-XmlChild $p 'disabledValue'); Keys = New-Object System.Collections.ArrayList
            }
            [void]$script:Admx.Policies.Add($pol)
            $key = $p.GetAttribute('key')
            if ($p.GetAttribute('valueName')) { Add-AdmxRef $script:Admx.Values "$key|$($p.GetAttribute('valueName'))" @{ Policy = $pol; Role = 'main' } }
            foreach ($side in 'enabledList', 'disabledList') {
                $list = Get-XmlChild $p $side
                if (-not $list) { continue }
                foreach ($i in $list.ChildNodes) {
                    if ($i.LocalName -ne 'item') { continue }
                    $k = @($i.GetAttribute('key'), $list.GetAttribute('defaultKey'), $key | Where-Object { $_ })[0]
                    Add-AdmxRef $script:Admx.Values "$k|$($i.GetAttribute('valueName'))" @{ Policy = $pol; Role = $side; Expected = Get-AdmxValue (Get-XmlChild $i 'value') }
                }
            }
            $elements = Get-XmlChild $p 'elements'
            if (-not $elements) { continue }
            foreach ($e in $elements.ChildNodes) {
                if ($e.NodeType -ne 'Element') { continue }
                $k = @($e.GetAttribute('key'), $key | Where-Object { $_ })[0]
                $ref = @{ Policy = $pol; Role = 'element'; Kind = $e.LocalName; Id = $e.GetAttribute('id'); Node = $e }
                if ($e.LocalName -eq 'list') { $ref.Prefix = $e.GetAttribute('valuePrefix'); Add-AdmxRef $script:Admx.Lists $k $ref }
                else { Add-AdmxRef $script:Admx.Values "$k|$($e.GetAttribute('valueName'))" $ref }
            }
        }
    }

    function Get-AdmxRefKey($A, [string]$Ref) {
        if ($Ref -match '^([^:]+):(.+)$') { return "$($A.Prefix[$Matches[1]]):$($Matches[2])" }
        return "$($A.Namespace):$Ref"
    }

    function Get-AdmxString($A, [string]$Text) {
        # $(string.X) -> tekst z ADML (plik językowy wczytywany przy pierwszym użyciu)
        if ($Text -notmatch '^\$\(string\.(.+)\)$') { return $Text }
        $id = $Matches[1]
        if ($null -eq $A.Strings) {
            $A.Strings = @{}; $A.Labels = @{}
            $adml = [System.IO.Path]::ChangeExtension($A.File.Name, '.adml')
            $file = $null
            foreach ($l in $script:Admx.Languages) {
                $try = [System.IO.Path]::Combine($A.File.DirectoryName, $l, $adml)
                if ([System.IO.File]::Exists($try)) { $file = $try; break }
            }
            if (-not $file) { $other = @(Get-ChildItem -LiteralPath $A.File.DirectoryName -Directory | ForEach-Object { Join-Path $_.FullName $adml } | Where-Object { [System.IO.File]::Exists($_) }); if ($other.Count) { $file = $other[0] } }
            if ($file) {
                try {
                    $res = Get-XmlChild (Read-XmlFile $file).DocumentElement 'resources'
                    $table = Get-XmlChild $res 'stringTable'
                    if ($table) { foreach ($s in $table.ChildNodes) { if ($s.LocalName -eq 'string') { $A.Strings[$s.GetAttribute('id')] = $s.InnerText.Trim() } } }
                    $pres = Get-XmlChild $res 'presentationTable'
                    if ($pres) {
                        foreach ($p in $pres.ChildNodes) {
                            if ($p.LocalName -ne 'presentation') { continue }
                            foreach ($c in $p.ChildNodes) { if ($c.NodeType -eq 'Element' -and $c.GetAttribute('refId')) { $A.Labels["$($p.GetAttribute('id'))|$($c.GetAttribute('refId'))"] = $c.InnerText.Trim() } }
                        }
                    }
                }
                catch { [void]$script:Admx.Errors.Add("${adml}: $($_.Exception.Message)") }
            }
        }
        if ($A.Strings.ContainsKey($id)) { return $A.Strings[$id] }
        return $id
    }

    function Get-AdmxCategoryPath([string]$Key) {
        $parts = @()
        for ($i = 0; $Key -and $i -lt 20 -and $script:Admx.Cats.ContainsKey($Key); $i++) {
            $c = $script:Admx.Cats[$Key]
            $parts = @(Get-AdmxString $c.File $c.Display) + $parts
            $Key = $c.Parent
        }
        return (@('Szablony administracyjne') + $parts) -join ' / '
    }

    function Format-AdmxElement($Ref, $Record) {
        $a = $Ref.Policy.File
        [void](Get-AdmxString $a '$(string.x)')        # wczytuje ADML razem z etykietami pól
        $label = $Ref.Id
        if ($Ref.Policy.Presentation -match '^\$\(presentation\.(.+)\)$') { $l = $a.Labels["$($Matches[1])|$($Ref.Id)"]; if ($l) { $label = $l.TrimEnd(':', ' ') } }
        $value = $Record.Text
        if ($Record.Deleted) { $value = '(usuwana)' }
        elseif ($Ref.Kind -eq 'list') { $value = if ($Record.Name -eq $Record.Text) { $Record.Text } else { '{0} = {1}' -f $Record.Name, $Record.Text } }
        elseif ($Ref.Kind -eq 'boolean') {
            $on = Get-AdmxValue (Get-XmlChild $Ref.Node 'trueValue'); if ($null -eq $on) { $on = '1' }
            $value = if ($Record.Text -eq $on) { 'Tak' } else { 'Nie' }
        }
        elseif ($Ref.Kind -eq 'enum') {
            foreach ($i in $Ref.Node.ChildNodes) {
                if ($i.LocalName -eq 'item' -and (Get-AdmxValue (Get-XmlChild $i 'value')) -eq $Record.Text) { $value = '{0} ({1})' -f (Get-AdmxString $a $i.GetAttribute('displayName')), $Record.Text; break }
            }
        }
        return '{0}: {1}' -f $label, $value
    }

    function Get-AdmxCatalog {
        # Wszystkie zasady z szablonów, także nieustawione w żadnym GPO (teksty wczytywane raz)
        if ($null -eq $script:Admx.Catalog) {
            $n = 0; $total = $script:Admx.Policies.Count
            $script:Admx.Catalog = @(foreach ($p in $script:Admx.Policies) {
                    $n++
                    if ($n % 200 -eq 1) { Set-EngineStatus "Wczytywanie nazw zasad… $n/$total" }
                    $scopes = switch ($p.Class) { 'Machine' { 'Komputer' } 'User' { 'Użytkownik' } default { 'Komputer', 'Użytkownik' } }
                    $name = Get-AdmxString $p.File $p.Display
                    $cat = Get-AdmxCategoryPath $p.Category
                    $keys = @($p.Keys | Select-Object -Unique) -join "`n"
                    foreach ($s in $scopes) {
                        [pscustomobject]@{ Name = $name; Scope = $s; Category = $cat; Registry = $keys; Id = "$($p.File.Namespace):$($p.Id)"; File = $p.File.File.Name; Explain = (Get-AdmxString $p.File $p.Explain) }
                    }
                })
        }
        return $script:Admx.Catalog
    }

    function Find-AdmxPolicy {
        # Zasady pasujące do tekstu i GPO, które je ustawiają. $Details - odczytane GPO, $Complete - czy udało się odczytać wszystkie
        param([string]$Text, $Details, [bool]$Complete = $true)
        $used = @{}
        foreach ($d in $Details) {
            foreach ($s in $d.Settings) {
                if (-not $s.PolicyId) { continue }
                $k = "$($s.Scope)|$($s.PolicyId)"
                if (-not $used.ContainsKey($k)) { $used[$k] = New-Object System.Collections.ArrayList }
                [void]$used[$k].Add([pscustomobject]@{ Gpo = $d.Name; Guid = $d.Guid; Folder = $d.Folder; State = $s.State; Value = $s.Value })
            }
        }
        foreach ($p in @(Get-AdmxCatalog)) {
            if (-not (Test-TextMatch "$($p.Name) $($p.Category) $($p.Registry) $($p.Id)" $Text)) { continue }
            $by = @(if ($used.ContainsKey("$($p.Scope)|$($p.Id)")) { $used["$($p.Scope)|$($p.Id)"] })
            $state = if ($by.Count) { "Ustawiona ($($by.Count))" } elseif ($Complete) { 'Nieskonfigurowana' } else { 'Nie wiadomo' }
            [pscustomobject]@{ Name = $p.Name; Scope = $p.Scope; Category = $p.Category; State = $state; Gpos = $by; Registry = $p.Registry; File = $p.File; Explain = $p.Explain }
        }
    }
    #endregion

    #region Pliki GPO
    function New-Setting([string]$Scope, [string]$Category, [string]$Name, [string]$State, [string]$Value, [string]$Raw = '', [string]$Explain = '', [string]$PolicyId = '') {
        return [pscustomobject]@{ Scope = $Scope; Category = $Category; Name = $Name; State = $State; Value = $Value; Raw = $Raw; Explain = $Explain; PolicyId = $PolicyId }
    }

    function Read-RegistryPol([string]$Path) {
        # Format PReg: nagłówek 8 bajtów, potem [klucz;wartość;typ;rozmiar;dane] w UTF-16LE
        $b = [System.IO.File]::ReadAllBytes($Path)
        if ($b.Length -lt 8 -or [BitConverter]::ToUInt32($b, 0) -ne 0x67655250) { throw 'nieprawidłowy nagłówek pliku Registry.pol' }
        $u = [System.Text.Encoding]::Unicode
        $types = @{ 0 = 'REG_NONE'; 1 = 'REG_SZ'; 2 = 'REG_EXPAND_SZ'; 3 = 'REG_BINARY'; 4 = 'REG_DWORD'; 5 = 'REG_DWORD_BE'; 7 = 'REG_MULTI_SZ'; 11 = 'REG_QWORD' }
        $pos = 8
        while ($pos + 2 -le $b.Length) {
            if ([BitConverter]::ToUInt16($b, $pos) -ne 0x5B) { throw "uszkodzony plik Registry.pol (pozycja $pos)" }
            $pos += 2
            $text = @('', '')
            foreach ($i in 0, 1) {
                $start = $pos
                while ($pos + 2 -le $b.Length -and ($b[$pos] -or $b[$pos + 1])) { $pos += 2 }
                if ($pos + 4 -gt $b.Length) { throw 'ucięty plik Registry.pol' }
                $text[$i] = $u.GetString($b, $start, $pos - $start)
                $pos += 4                              # znak NUL i średnik
            }
            if ($pos + 12 -gt $b.Length) { throw 'ucięty plik Registry.pol' }
            $type = [int][BitConverter]::ToUInt32($b, $pos)
            $size = [int64][BitConverter]::ToUInt32($b, $pos + 6)
            $pos += 12
            if ($pos + $size + 2 -gt $b.Length) { throw 'ucięty plik Registry.pol' }
            $size = [int]$size
            $data = switch ($type) {
                { $_ -in 1, 2 } { $u.GetString($b, $pos, $size).TrimEnd([char]0); break }
                7 { ($u.GetString($b, $pos, $size).TrimEnd([char]0) -replace "`0", "`n"); break }
                4 { if ($size -ge 4) { [string][BitConverter]::ToUInt32($b, $pos) } else { '' }; break }
                11 { if ($size -ge 8) { [string][BitConverter]::ToUInt64($b, $pos) } else { '' }; break }
                default { if ($size) { [BitConverter]::ToString($b, $pos, [Math]::Min($size, 256)) + $(if ($size -gt 256) { "… ($size B)" }) } else { '' } }
            }
            $pos += $size + 2
            $name = $text[1]; $deleted = $false; $clear = $false
            if ($name -match '^\*\*del\.(.*)$') { $name = $Matches[1]; $deleted = $true }
            elseif ($name -match '^\*\*soft\.(.*)$') { $name = $Matches[1] }
            elseif ($name -match '^\*\*delvals') { $clear = $true }
            [pscustomobject]@{ Key = $text[0]; Name = $name; Type = $(if ($types.ContainsKey($type)) { $types[$type] } else { "REG_$type" }); Text = [string]$data; Deleted = $deleted; ClearKey = $clear }
        }
    }

    function Test-AdmxPolicyState($Items) {
        # Stan zasady z jej wpisów rejestru; $null - wpisy nie pasują do tej zasady (inna korzysta z tej samej wartości)
        $pol = $Items[0].Ref.Policy
        foreach ($i in $Items) {
            if ($i.Ref.Role -ne 'main') { continue }
            $v = if ($i.Record.Deleted) { '<delete>' } else { $i.Record.Text }
            $on = if ($null -ne $pol.On) { $pol.On } else { '1' }
            $off = if ($null -ne $pol.Off) { $pol.Off } else { '<delete>' }
            if ($v -eq $on) { return 'Włączone' }
            if ($v -eq $off) { return 'Wyłączone' }
            return $null
        }
        $lists = @($Items | Where-Object { $_.Ref.Role -like '*List' })
        foreach ($role in @(@('enabledList', 'Włączone'), @('disabledList', 'Wyłączone'))) {
            $own = @($lists | Where-Object { $_.Ref.Role -eq $role[0] })
            if ($own.Count -and -not @($own | Where-Object { $(if ($_.Record.Deleted) { '<delete>' } else { $_.Record.Text }) -ne $_.Ref.Expected }).Count) { return $role[1] }
        }
        $elements = @($Items | Where-Object { $_.Ref.Role -eq 'element' })
        if (-not $elements.Count) { return $null }
        if (@($elements | Where-Object { -not $_.Record.Deleted -and -not $_.Record.ClearKey }).Count) { return 'Włączone' }
        return 'Wyłączone'
    }

    function ConvertFrom-RegistryPol {
        param([string]$Path, [string]$Scope)
        $class = if ($Scope -eq 'Komputer') { 'Machine' } else { 'User' }
        $hive = if ($Scope -eq 'Komputer') { 'HKLM' } else { 'HKCU' }
        $records = @(Read-RegistryPol $Path)
        $groups = [ordered]@{}
        for ($n = 0; $n -lt $records.Count; $n++) {
            $r = $records[$n]
            $refs = @()
            if (-not $r.ClearKey) { $refs = @($script:Admx.Values["$($r.Key)|$($r.Name)".ToLowerInvariant()]) }
            if (-not @($refs | Where-Object { $_ }).Count) { $refs = @($script:Admx.Lists[$r.Key.ToLowerInvariant()]) }
            foreach ($ref in $refs) {
                if (-not $ref -or $ref.Policy.Class -notin $class, 'Both') { continue }
                if ($ref.Kind -eq 'list' -and $ref.Prefix -and -not $r.ClearKey -and -not $r.Name.StartsWith($ref.Prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
                $id = "$($ref.Policy.File.Namespace):$($ref.Policy.Id)"
                if (-not $groups.Contains($id)) { $groups[$id] = New-Object System.Collections.ArrayList }
                [void]$groups[$id].Add([pscustomobject]@{ Ref = $ref; Record = $r; Index = $n })
            }
        }
        $covered = @{}
        foreach ($items in $groups.Values) {
            $state = Test-AdmxPolicyState $items
            if (-not $state) { continue }
            $pol = $items[0].Ref.Policy
            foreach ($i in $items) { $covered[$i.Index] = $true }
            $values = if ($state -eq 'Włączone') { @($items | Where-Object { $_.Ref.Role -eq 'element' -and -not $_.Record.ClearKey } | ForEach-Object { Format-AdmxElement $_.Ref $_.Record }) } else { @() }
            $raw = @($items | ForEach-Object { Format-RegRecord $_.Record $hive } | Select-Object -Unique)
            New-Setting $Scope (Get-AdmxCategoryPath $pol.Category) (Get-AdmxString $pol.File $pol.Display) $state ($values -join "`n") ($raw -join "`n") (Get-AdmxString $pol.File $pol.Explain) "$($pol.File.Namespace):$($pol.Id)"
        }
        for ($n = 0; $n -lt $records.Count; $n++) {
            if ($covered[$n]) { continue }
            $r = $records[$n]
            $raw = Format-RegRecord $r $hive
            if ($r.Key -match '(?i)\\WindowsFirewall\\(?:\w+\\)?FirewallRules$' -and -not $r.Deleted -and -not $r.ClearKey) {
                $f = @{}
                foreach ($p in $r.Text -split '\|') { if ($p -match '^([^=]+)=(.*)$') { $f[$Matches[1]] = $(if ($f[$Matches[1]]) { $f[$Matches[1]] + ', ' + $Matches[2] } else { $Matches[2] }) } }
                $desc = @(foreach ($k in 'Dir', 'Action', 'Protocol', 'LPort', 'RPort', 'RA4', 'RA6', 'App', 'Svc', 'Profile') { if ($f[$k]) { "${k}: $($f[$k])" } }) -join "`n"
                New-Setting $Scope 'Zapora systemu Windows / Reguły' $(if ($f['Name']) { $f['Name'] } else { $r.Name }) $(if ($f['Active'] -eq 'FALSE') { 'Wyłączone' } else { 'Włączone' }) $desc $raw
            }
            elseif ($r.Key -match '(?i)\\SrpV2\\(\w+)\\' -and $r.Text -like '<*') {
                $x = New-Object System.Xml.XmlDocument; $x.XmlResolver = $null
                $name = $r.Key; $action = 'Zdefiniowano'
                try { $x.LoadXml($r.Text); $name = $x.DocumentElement.GetAttribute('Name'); $action = $x.DocumentElement.GetAttribute('Action') } catch { }
                New-Setting $Scope "AppLocker / $(([regex]::Match($r.Key, '(?i)\\SrpV2\\(\w+)')).Groups[1].Value)" $name $action $r.Text $raw
            }
            else {
                $state = if ($r.ClearKey) { 'Czyszczenie klucza' } elseif ($r.Deleted) { 'Usuwana' } elseif ($r.Name -like '`*`**') { 'Polecenie' } else { 'Ustawiona' }
                New-Setting $Scope "Dodatkowe ustawienia rejestru / $hive\$($r.Key)" $(if ($r.Name) { $r.Name } else { '(domyślna)' }) $state $r.Text $raw 'Brak opisu w szablonach ADMX – wartość pokazana wprost z Registry.pol.'
            }
        }
    }

    function Format-RegRecord($Record, [string]$Hive) {
        if ($Record.ClearKey) { return "$Hive\$($Record.Key)  [usuń wszystkie wartości]" }
        if ($Record.Deleted) { return "$Hive\$($Record.Key) ! $($Record.Name)  [usuń]" }
        return '{0}\{1} ! {2} = {3} ({4})' -f $Hive, $Record.Key, $Record.Name, ($Record.Text -replace "`n", '; '), $Record.Type
    }

    function Read-IniFile([string]$Path) {
        # Sekcja -> lista wpisów @(nazwa, wartość); wiersze bez «=» (prawa plików i rejestru) mają pustą wartość
        $sections = [ordered]@{}
        $current = $null
        foreach ($line in [System.IO.File]::ReadAllText($Path) -split "`r?`n") {
            $line = $line.Trim().Trim([char]0)
            if (-not $line -or $line[0] -eq ';') { continue }
            if ($line -match '^\[(.+)\]$') {
                if (-not $sections.Contains($Matches[1])) { $sections[$Matches[1]] = New-Object System.Collections.ArrayList }
                $current = $sections[$Matches[1]]
                continue
            }
            if ($null -eq $current) { continue }
            $eq = if ($line[0] -eq '"') { -1 } else { $line.IndexOf('=') }
            if ($eq -gt 0) { [void]$current.Add(@($line.Substring(0, $eq).Trim(), $line.Substring($eq + 1).Trim())) }
            else { [void]$current.Add(@($line, '')) }
        }
        return $sections
    }

    $script:SecurityNames = @{
        MinimumPasswordAge = 'Minimalny okres ważności hasła (dni)'; MaximumPasswordAge = 'Maksymalny okres ważności hasła (dni)'; MinimumPasswordLength = 'Minimalna długość hasła'
        PasswordComplexity = 'Hasło musi spełniać wymagania co do złożoności'; PasswordHistorySize = 'Wymuszaj tworzenie historii haseł'; ClearTextPassword = 'Zapisz hasła dla odszyfrowania odwracalnego'
        LockoutBadCount = 'Próg blokady konta'; ResetLockoutCount = 'Wyzeruj licznik blokady po (min)'; LockoutDuration = 'Czas trwania blokady konta (min)'; AllowAdministratorLockout = 'Zezwalaj na blokadę konta administratora'
        MaxTicketAge = 'Maksymalny okres ważności biletu użytkownika (godz.)'; MaxRenewAge = 'Maksymalny okres odnawiania biletu (dni)'; MaxServiceAge = 'Maksymalny okres ważności biletu usługi (min)'
        MaxClockSkew = 'Maksymalna tolerancja zegara (min)'; TicketValidateClient = 'Wymuszaj ograniczenia logowania użytkowników'; NewAdministratorName = 'Zmień nazwę konta administratora'
        NewGuestName = 'Zmień nazwę konta gościa'; EnableAdminAccount = 'Stan konta administratora'; EnableGuestAccount = 'Stan konta gościa'; ForceLogoffWhenHourExpire = 'Wymuś wylogowanie po upływie godzin logowania'
        LSAAnonymousNameLookup = 'Zezwalaj na anonimową translację identyfikatorów SID/nazw'
        SeNetworkLogonRight = 'Uzyskiwanie dostępu do tego komputera z sieci'; SeDenyNetworkLogonRight = 'Odmowa dostępu do tego komputera z sieci'; SeInteractiveLogonRight = 'Logowanie lokalne'
        SeDenyInteractiveLogonRight = 'Odmowa logowania lokalnego'; SeRemoteInteractiveLogonRight = 'Logowanie za pomocą usług pulpitu zdalnego'; SeDenyRemoteInteractiveLogonRight = 'Odmowa logowania za pomocą usług pulpitu zdalnego'
        SeBatchLogonRight = 'Logowanie w trybie wsadowym'; SeDenyBatchLogonRight = 'Odmowa logowania w trybie wsadowym'; SeServiceLogonRight = 'Logowanie w trybie usługi'; SeDenyServiceLogonRight = 'Odmowa logowania w trybie usługi'
        SeBackupPrivilege = 'Wykonywanie kopii zapasowych plików i katalogów'; SeRestorePrivilege = 'Przywracanie plików i katalogów'; SeDebugPrivilege = 'Debugowanie programów'; SeShutdownPrivilege = 'Zamykanie systemu'
        SeRemoteShutdownPrivilege = 'Wymuszanie zamknięcia z systemu zdalnego'; SeTakeOwnershipPrivilege = 'Przejmowanie na własność plików lub innych obiektów'; SeLoadDriverPrivilege = 'Ładowanie i zwalnianie sterowników urządzeń'
        SeSystemtimePrivilege = 'Zmiana czasu systemowego'; SeTimeZonePrivilege = 'Zmiana strefy czasowej'; SeMachineAccountPrivilege = 'Dodawanie stacji roboczych do domeny'; SeImpersonatePrivilege = 'Personifikacja klienta po uwierzytelnieniu'
        SeSecurityPrivilege = 'Zarządzanie dziennikami inspekcji i zabezpieczeń'; SeTcbPrivilege = 'Działanie jako element systemu operacyjnego'; SeChangeNotifyPrivilege = 'Pomijanie sprawdzania przebiegu'
        SeEnableDelegationPrivilege = 'Określanie kont zaufanych w kwestii delegowania'; SeAssignPrimaryTokenPrivilege = 'Zamiana tokenu na poziomie procesu'; SeAuditPrivilege = 'Generowanie zdarzeń inspekcji zabezpieczeń'
        SeCreateTokenPrivilege = 'Tworzenie obiektu tokenu'; SeLockMemoryPrivilege = 'Blokowanie stron w pamięci'; SeIncreaseQuotaPrivilege = 'Dostosowywanie przydziałów pamięci dla procesów'
        SeCreateGlobalPrivilege = 'Tworzenie obiektów globalnych'; SeCreatePagefilePrivilege = 'Tworzenie pliku stronicowania'; SeCreatePermanentPrivilege = 'Tworzenie trwałych obiektów udostępnionych'
        SeCreateSymbolicLinkPrivilege = 'Tworzenie łączy symbolicznych'; SeIncreaseBasePriorityPrivilege = 'Zwiększanie priorytetu planowania'; SeIncreaseWorkingSetPrivilege = 'Zwiększanie zestawu roboczego procesu'
        SeManageVolumePrivilege = 'Wykonywanie zadań konserwacji woluminów'; SeProfileSingleProcessPrivilege = 'Profilowanie pojedynczego procesu'; SeSystemProfilePrivilege = 'Profilowanie wydajności systemu'
        SeRelabelPrivilege = 'Modyfikowanie etykiety obiektu'; SeSyncAgentPrivilege = 'Synchronizowanie danych usługi katalogowej'; SeSystemEnvironmentPrivilege = 'Modyfikowanie wartości środowiskowych oprogramowania układowego'
        SeUndockPrivilege = 'Usuwanie komputera ze stacji dokującej'; SeTrustedCredManAccessPrivilege = 'Dostęp do Menedżera poświadczeń jako zaufany obiekt wywołujący'
        AuditSystemEvents = 'Przeprowadź inspekcję zdarzeń systemowych'; AuditLogonEvents = 'Przeprowadź inspekcję zdarzeń logowania'; AuditObjectAccess = 'Przeprowadź inspekcję dostępu do obiektów'
        AuditPrivilegeUse = 'Przeprowadź inspekcję użycia uprawnień'; AuditPolicyChange = 'Przeprowadź inspekcję zmian zasad'; AuditAccountManage = 'Przeprowadź inspekcję zarządzania kontami'
        AuditProcessTracking = 'Przeprowadź inspekcję śledzenia procesów'; AuditDSAccess = 'Przeprowadź inspekcję dostępu do usługi katalogowej'; AuditAccountLogon = 'Przeprowadź inspekcję zdarzeń logowania na kontach'
    }

    #region Opcje zabezpieczeń: pełne nazwy
    # Najpierw nazwy z tego systemu (te same, które pokazuje edytor zasad, w języku Windows), potem ta tabela.
    # Zapis: ścieżka = nazwa | rodzaj (b - włączone/wyłączone; 0=...;1=... - lista wartości)
    $script:SecurityOptionTable = @'
%L\AuditBaseObjects = Audit: Audit the access of global system objects | b
%L\FullPrivilegeAuditing = Audit: Audit the use of Backup and Restore privilege | b
%L\SCENoApplyLegacyAuditPolicy = Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings | b
%L\CrashOnAuditFail = Audit: Shut down system immediately if unable to log security audits | b
%L\LimitBlankPasswordUse = Accounts: Limit local account use of blank passwords to console logon only | b
%P\NoConnectedUser = Accounts: Block Microsoft accounts | 0=This policy is disabled;1=Users can't add Microsoft accounts;3=Users can't add or log on with Microsoft accounts
MACHINE\Software\Policies\Microsoft\Windows NT\DCOM\MachineAccessRestriction = DCOM: Machine Access Restrictions in Security Descriptor Definition Language (SDDL) syntax
MACHINE\Software\Policies\Microsoft\Windows NT\DCOM\MachineLaunchRestriction = DCOM: Machine Launch Restrictions in Security Descriptor Definition Language (SDDL) syntax
%P\UndockWithoutLogon = Devices: Allow undock without having to log on | b
%W\AllocateDASD = Devices: Allowed to format and eject removable media | 0=Administrators;1=Administrators and Power Users;2=Administrators and Interactive Users
%W\AllocateCDRoms = Devices: Restrict CD-ROM access to locally logged-on user only | b
%W\AllocateFloppies = Devices: Restrict floppy access to locally logged-on user only | b
%C\Control\Print\Providers\LanMan Print Services\Servers\AddPrinterDrivers = Devices: Prevent users from installing printer drivers | b
%L\SubmitControl = Domain controller: Allow server operators to schedule tasks | b
%C\Services\NTDS\Parameters\LDAPServerIntegrity = Domain controller: LDAP server signing requirements | 1=None;2=Require signing
%C\Services\NTDS\Parameters\LdapEnforceChannelBinding = Domain controller: LDAP server channel binding token requirements | 0=Never;1=When supported;2=Always
%N\RefusePasswordChange = Domain controller: Refuse machine account password changes | b
%N\RequireSignOrSeal = Domain member: Digitally encrypt or sign secure channel data (always) | b
%N\SealSecureChannel = Domain member: Digitally encrypt secure channel data (when possible) | b
%N\SignSecureChannel = Domain member: Digitally sign secure channel data (when possible) | b
%N\DisablePasswordChange = Domain member: Disable machine account password changes | b
%N\MaximumPasswordAge = Domain member: Maximum machine account password age
%N\RequireStrongKey = Domain member: Require strong (Windows 2000 or later) session key | b
%P\DontDisplayLastUserName = Interactive logon: Don't display last signed-in | b
%P\DontDisplayUserName = Interactive logon: Don't display username at sign-in | b
%P\DontDisplayLockedUserId = Interactive logon: Display user information when the session is locked | 1=User display name, domain and user names;2=User display name only;3=Do not display user information;4=Domain and user names only
%P\DisableCAD = Interactive logon: Do not require CTRL+ALT+DEL | b
%P\MaxDevicePasswordFailedAttempts = Interactive logon: Machine account lockout threshold
%P\InactivityTimeoutSecs = Interactive logon: Machine inactivity limit
%P\LegalNoticeText = Interactive logon: Message text for users attempting to log on
%P\LegalNoticeCaption = Interactive logon: Message title for users attempting to log on
%W\CachedLogonsCount = Interactive logon: Number of previous logons to cache (in case domain controller is not available)
%W\PasswordExpiryWarning = Interactive logon: Prompt user to change password before expiration
%W\ForceUnlockLogon = Interactive logon: Require Domain Controller authentication to unlock workstation | b
%P\ScForceOption = Interactive logon: Require Windows Hello for Business or smart card | b
%W\ScRemoveOption = Interactive logon: Smart card removal behavior | 0=No Action;1=Lock Workstation;2=Force Logoff;3=Disconnect if a remote Remote Desktop Services session
%C\Services\LanmanWorkstation\Parameters\RequireSecuritySignature = Microsoft network client: Digitally sign communications (always) | b
%C\Services\LanmanWorkstation\Parameters\EnableSecuritySignature = Microsoft network client: Digitally sign communications (if server agrees) | b
%C\Services\LanmanWorkstation\Parameters\EnablePlainTextPassword = Microsoft network client: Send unencrypted password to third-party SMB servers | b
%S\AutoDisconnect = Microsoft network server: Amount of idle time required before suspending session
%S\RequireSecuritySignature = Microsoft network server: Digitally sign communications (always) | b
%S\EnableSecuritySignature = Microsoft network server: Digitally sign communications (if client agrees) | b
%S\EnableForcedLogOff = Microsoft network server: Disconnect clients when logon hours expire | b
%S\SmbServerNameHardeningLevel = Microsoft network server: Server SPN target name validation level | 0=Off;1=Accept if provided by client;2=Required from client
%L\RestrictAnonymousSAM = Network access: Do not allow anonymous enumeration of SAM accounts | b
%L\RestrictAnonymous = Network access: Do not allow anonymous enumeration of SAM accounts and shares | b
%L\DisableDomainCreds = Network access: Do not allow storage of passwords and credentials for network authentication | b
%L\EveryoneIncludesAnonymous = Network access: Let Everyone permissions apply to anonymous users | b
%S\NullSessionPipes = Network access: Named Pipes that can be accessed anonymously
%S\NullSessionShares = Network access: Shares that can be accessed anonymously
%S\RestrictNullSessAccess = Network access: Restrict anonymous access to Named Pipes and Shares | b
%C\Control\SecurePipeServers\Winreg\AllowedExactPaths\Machine = Network access: Remotely accessible registry paths
%C\Control\SecurePipeServers\Winreg\AllowedPaths\Machine = Network access: Remotely accessible registry paths and sub-paths
%L\RestrictRemoteSAM = Network access: Restrict clients allowed to make remote calls to SAM
%L\ForceGuest = Network access: Sharing and security model for local accounts | 0=Classic - local users authenticate as themselves;1=Guest only - local users authenticate as Guest
%L\UseMachineId = Network security: Allow Local System to use computer identity for NTLM | b
%L\MSV1_0\AllowNullSessionFallback = Network security: Allow LocalSystem NULL session fallback | b
%L\pku2u\AllowOnlineID = Network security: Allow PKU2U authentication requests to this computer to use online identities | b
%P\Kerberos\Parameters\SupportedEncryptionTypes = Network security: Configure encryption types allowed for Kerberos
%L\NoLMHash = Network security: Do not store LAN Manager hash value on next password change | b
%L\LmCompatibilityLevel = Network security: LAN Manager authentication level | 0=Send LM & NTLM responses;1=Send LM & NTLM - use NTLMv2 session security if negotiated;2=Send NTLM response only;3=Send NTLMv2 response only;4=Send NTLMv2 response only. Refuse LM;5=Send NTLMv2 response only. Refuse LM & NTLM
%C\Services\LDAP\LDAPClientIntegrity = Network security: LDAP client signing requirements | 0=None;1=Negotiate signing;2=Require signing
%L\MSV1_0\NTLMMinClientSec = Network security: Minimum session security for NTLM SSP based (including secure RPC) clients | 0=No minimum;524288=Require NTLMv2 session security;536870912=Require 128-bit encryption;537395200=Require NTLMv2 session security, Require 128-bit encryption
%L\MSV1_0\NTLMMinServerSec = Network security: Minimum session security for NTLM SSP based (including secure RPC) servers | 0=No minimum;524288=Require NTLMv2 session security;536870912=Require 128-bit encryption;537395200=Require NTLMv2 session security, Require 128-bit encryption
%L\MSV1_0\ClientAllowedNTLMServers = Network security: Restrict NTLM: Add remote server exceptions for NTLM authentication
%N\DCAllowedNTLMServers = Network security: Restrict NTLM: Add server exceptions in this domain
%L\MSV1_0\AuditReceivingNTLMTraffic = Network security: Restrict NTLM: Audit Incoming NTLM Traffic | 0=Disable;1=Enable auditing for domain accounts;2=Enable auditing for all accounts
%N\AuditNTLMInDomain = Network security: Restrict NTLM: Audit NTLM authentication in this domain | 0=Disable;1=Enable for domain accounts to domain servers;3=Enable for domain accounts;5=Enable for domain servers;7=Enable all
%L\MSV1_0\RestrictReceivingNTLMTraffic = Network security: Restrict NTLM: Incoming NTLM traffic | 0=Allow all;1=Deny all domain accounts;2=Deny all accounts
%N\RestrictNTLMInDomain = Network security: Restrict NTLM: NTLM authentication in this domain | 0=Disable;1=Deny for domain accounts to domain servers;3=Deny for domain accounts;5=Deny for domain servers;7=Deny all
%L\MSV1_0\RestrictSendingNTLMTraffic = Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers | 0=Allow all;1=Audit all;2=Deny all
MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SecurityLevel = Recovery console: Allow automatic administrative logon | b
MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole\SetCommand = Recovery console: Allow floppy copy and access to all drives and all folders | b
%P\ShutdownWithoutLogon = Shutdown: Allow system to be shut down without having to log on | b
%M\Memory Management\ClearPageFileAtShutdown = Shutdown: Clear virtual memory pagefile | b
MACHINE\Software\Policies\Microsoft\Cryptography\ForceKeyProtection = System cryptography: Force strong key protection for user keys stored on the computer | 0=User input is not required when new keys are stored and used;1=User is prompted when the key is first used;2=User must enter a password each time they use a key
%L\FIPSAlgorithmPolicy\Enabled = System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing | b
%L\FIPSAlgorithmPolicy = System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing | b
%M\Kernel\ObCaseInsensitive = System objects: Require case insensitivity for non-Windows subsystems | b
%M\ProtectionMode = System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links) | b
%M\SubSystems\optional = System settings: Optional subsystems
MACHINE\Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers\AuthenticodeEnabled = System settings: Use Certificate Rules on Windows Executables for Software Restriction Policies | b
%P\FilterAdministratorToken = User Account Control: Admin Approval Mode for the Built-in Administrator account | b
%P\EnableUIADesktopToggle = User Account Control: Allow UIAccess applications to prompt for elevation without using the secure desktop | b
%P\ConsentPromptBehaviorAdmin = User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode | 0=Elevate without prompting;1=Prompt for credentials on the secure desktop;2=Prompt for consent on the secure desktop;3=Prompt for credentials;4=Prompt for consent;5=Prompt for consent for non-Windows binaries
%P\ConsentPromptBehaviorUser = User Account Control: Behavior of the elevation prompt for standard users | 0=Automatically deny elevation requests;1=Prompt for credentials on the secure desktop;3=Prompt for credentials
%P\EnableInstallerDetection = User Account Control: Detect application installations and prompt for elevation | b
%P\ValidateAdminCodeSignatures = User Account Control: Only elevate executables that are signed and validated | b
%P\EnableSecureUIAPaths = User Account Control: Only elevate UIAccess applications that are installed in secure locations | b
%P\EnableLUA = User Account Control: Run all administrators in Admin Approval Mode | b
%P\PromptOnSecureDesktop = User Account Control: Switch to the secure desktop when prompting for elevation | b
%P\EnableVirtualization = User Account Control: Virtualize file and registry write failures to per-user locations | b
'@
    $script:SecurityOptions = $null

    function Resolve-IndirectString([string]$Text) {
        # «@wsecedit.dll,-59001» -> tekst z zasobów systemu w języku Windows; pusty, gdy się nie uda
        if ($Text -notlike '@*') { return $Text }
        try {
            if (-not ('GpoExplorer.Shell' -as [type])) {
                Add-Type -Namespace GpoExplorer -Name Shell -MemberDefinition '[System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] public static extern int SHLoadIndirectString(string source, System.Text.StringBuilder buffer, int size, System.IntPtr reserved);'
            }
            $sb = New-Object System.Text.StringBuilder 1024
            if ([GpoExplorer.Shell]::SHLoadIndirectString($Text, $sb, $sb.Capacity, [IntPtr]::Zero) -eq 0) { return $sb.ToString() }
        }
        catch { Write-Verbose $_.Exception.Message }
        return ''
    }

    function Initialize-SecurityOptions {
        $c = 'MACHINE\System\CurrentControlSet'
        $short = @{ '%C' = $c; '%L' = "$c\Control\Lsa"; '%N' = "$c\Services\Netlogon\Parameters"; '%S' = "$c\Services\LanManServer\Parameters"; '%M' = "$c\Control\Session Manager"
            '%P' = 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System'; '%W' = 'MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
        }
        $all = @{}
        foreach ($line in $script:SecurityOptionTable -split "`r?`n") {
            if ($line -notmatch '^(.+?) = (.+?)(?: \| (.+))?$') { continue }
            $path = $Matches[1]; $name = $Matches[2]; $kind = $Matches[3]
            if ($short.ContainsKey($path.Substring(0, 2))) { $path = $short[$path.Substring(0, 2)] + $path.Substring(2) }
            $o = @{ Name = $name; English = $name; Bool = ($kind -eq 'b'); Choices = @{} }
            if ($kind -and $kind -ne 'b') { foreach ($p in $kind -split ';') { $i = $p.IndexOf('='); $o.Choices[$p.Substring(0, $i)] = $p.Substring($i + 1) } }
            $all[$path.ToLowerInvariant()] = $o
        }
        if ([System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
            try {
                $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SeCEdit\Reg Values')
                if ($root) {
                    foreach ($sub in $root.GetSubKeyNames()) {
                        $k = $root.OpenSubKey($sub)
                        $name = Resolve-IndirectString ([string]$k.GetValue('DisplayName'))
                        if ($name) {
                            $path = ($sub -replace '/', '\').ToLowerInvariant()
                            if (-not $all.ContainsKey($path)) { $all[$path] = @{ Name = $name; English = ''; Bool = $false; Choices = @{} } }
                            $all[$path].Name = $name
                            if ([string]$k.GetValue('DisplayType') -eq '0') { $all[$path].Bool = $true }
                            foreach ($p in @($k.GetValue('DisplayChoices'))) {
                                if ([string]$p -match '^([^|]+)\|(.+)$') { $value = $Matches[1]; $t = Resolve-IndirectString $Matches[2]; if ($t) { $all[$path].Choices[$value] = $t } }
                            }
                        }
                        $k.Close()
                    }
                    $root.Close()
                }
            }
            catch { Write-Verbose "Nazwy opcji zabezpieczeń: $($_.Exception.Message)" }
        }
        $script:SecurityOptions = $all
    }

    function New-SecurityOptionSetting([string]$Path, [string]$Data, [string]$Raw) {
        if (-not $script:SecurityOptions) { Initialize-SecurityOptions }
        $root = 'Ustawienia zabezpieczeń / Opcje zabezpieczeń'
        $o = $script:SecurityOptions[$Path.ToLowerInvariant()]
        if (-not $o) { return New-Setting 'Komputer' $root $Path 'Zdefiniowano' $Data $Raw 'Brak pełnej nazwy tej opcji – pokazana ścieżka rejestru.' }
        $value = $Data
        if ($o.Choices.ContainsKey($Data)) { $value = '{0} ({1})' -f $o.Choices[$Data], $Data }
        elseif ($o.Bool -and $Data -in '0', '1') { $value = if ($Data -eq '1') { 'Włączone' } else { 'Wyłączone' } }
        # Nazwa angielska zostaje w opisie, żeby szukanie działało w obu językach
        $explain = if ($o.English -and $o.English -ne $o.Name) { "Nazwa angielska: $($o.English)" } else { '' }
        return New-Setting 'Komputer' $root $o.Name 'Zdefiniowano' $value $Raw $explain
    }
    #endregion

    function ConvertFrom-GptTmpl([string]$Path) {
        $S = 'Komputer'; $root = 'Ustawienia zabezpieczeń'
        $ini = Read-IniFile $Path
        $auditText = @{ '0' = 'Bez inspekcji'; '1' = 'Sukces'; '2' = 'Niepowodzenie'; '3' = 'Sukces, niepowodzenie' }
        $startText = @{ '2' = 'Automatyczny'; '3' = 'Ręczny'; '4' = 'Wyłączony' }
        foreach ($section in $ini.Keys) {
            foreach ($e in $ini[$section]) {
                $n = $e[0]; $v = $e[1].Trim('"', ' ')
                $label = if ($script:SecurityNames.ContainsKey($n)) { $script:SecurityNames[$n] } else { $n }
                $raw = "[$section] $n = $($e[1])"
                switch ($section) {
                    { $_ -in 'Unicode', 'Version', 'Profile Description' } { break }
                    'System Access' {
                        $cat = if ($n -like '*Lockout*') { 'Zasady blokady konta' } elseif ($n -like '*Password*') { 'Zasady haseł' } else { 'Opcje zabezpieczeń' }
                        if ($n -in 'PasswordComplexity', 'ClearTextPassword', 'EnableAdminAccount', 'EnableGuestAccount', 'ForceLogoffWhenHourExpire', 'LSAAnonymousNameLookup', 'AllowAdministratorLockout') { $v = if ($v -eq '1') { 'Włączone' } else { 'Wyłączone' } }
                        elseif ($n -eq 'MaximumPasswordAge' -and $v -eq '-1') { $v = 'Hasło nigdy nie wygasa' }
                        elseif ($n -eq 'LockoutDuration' -and $v -eq '-1') { $v = 'Do odblokowania przez administratora' }
                        New-Setting $S "$root / $cat" $label 'Zdefiniowano' $v $raw; break
                    }
                    'Kerberos Policy' { New-Setting $S "$root / Zasady Kerberos" $label 'Zdefiniowano' $v $raw; break }
                    'Event Audit' { New-Setting $S "$root / Zasady inspekcji" $label 'Zdefiniowano' $(if ($auditText.ContainsKey($v)) { $auditText[$v] } else { $v }) $raw; break }
                    'Privilege Rights' { New-Setting $S "$root / Przypisywanie praw użytkownika" $(if ($label -ne $n) { "$label ($n)" } else { $n }) 'Zdefiniowano' $(if ($v) { Resolve-SidList $v } else { '(nikt)' }) $raw; break }
                    'Registry Values' {
                        $d = $v; if ($v -match '(?s)^(\d+),(.*)$') { $d = $Matches[2].Trim('"') }
                        New-SecurityOptionSetting $n $d $raw; break
                    }
                    'Group Membership' {
                        $kind = if ($n -like '*__Memberof') { 'jest członkiem' } else { 'członkowie' }
                        $g = Resolve-SidName ($n -replace '^\*', '' -replace '__Member(s|of)$', '')
                        New-Setting $S "$root / Grupy z ograniczeniami" "$g – $kind" 'Zdefiniowano' $(if ($v) { Resolve-SidList $v } else { '(brak)' }) $raw; break
                    }
                    'Service General Setting' {
                        $p = @($n -split ',', 3 | ForEach-Object { $_.Trim('"') })
                        New-Setting $S "$root / Usługi systemowe" $p[0] 'Zdefiniowano' ('Uruchamianie: {0}' -f $(if ($p.Count -gt 1 -and $startText.ContainsKey($p[1])) { $startText[$p[1]] } else { 'bez zmian' })) $raw; break
                    }
                    { $_ -in 'File Security', 'Registry Keys' } {
                        $p = @($n -split ',', 3 | ForEach-Object { $_.Trim('"') })
                        New-Setting $S "$root / $(if ($section -eq 'File Security') { 'System plików' } else { 'Rejestr (uprawnienia)' })" $p[0] 'Zdefiniowano' $(if ($p.Count -gt 2) { $p[2] } else { '' }) $raw; break
                    }
                    default { New-Setting $S "$root / $section" $label 'Zdefiniowano' $v $raw }
                }
            }
        }
    }

    function ConvertFrom-AuditCsv([string]$Path) {
        $rows = @([System.IO.File]::ReadAllText($Path) | ConvertFrom-Csv -Header 'Machine', 'Target', 'Sub', 'Guid', 'Inclusion', 'Exclusion', 'Value' | Select-Object -Skip 1)
        $text = @{ '0' = 'Bez inspekcji'; '1' = 'Sukces'; '2' = 'Niepowodzenie'; '3' = 'Sukces, niepowodzenie' }
        foreach ($r in $rows) {
            if (-not $r.Sub) { continue }
            New-Setting 'Komputer' 'Ustawienia zabezpieczeń / Zaawansowane zasady inspekcji' $r.Sub 'Zdefiniowano' $(if ($r.Value -and $text.ContainsKey($r.Value)) { $text[$r.Value] } else { $r.Inclusion }) "$($r.Guid) $($r.Target)"
        }
    }

    function ConvertFrom-ScriptsIni([string]$Path, [string]$Scope) {
        $ini = Read-IniFile $Path
        $kind = if ([System.IO.Path]::GetFileName($Path) -like 'ps*') { 'PowerShell' } else { 'Skrypt' }
        $events = @{ Logon = 'Logowanie'; Logoff = 'Wylogowywanie'; Startup = 'Uruchamianie'; Shutdown = 'Zamykanie' }
        foreach ($section in $ini.Keys) {
            if (-not $events.ContainsKey($section)) { continue }
            $params = @{}
            foreach ($e in $ini[$section]) { if ($e[0] -match '^(\d+)Parameters$') { $params[$Matches[1]] = $e[1] } }
            foreach ($e in $ini[$section]) {
                if ($e[0] -notmatch '^(\d+)CmdLine$') { continue }
                New-Setting $Scope "Skrypty / $($events[$section])" $e[1] $kind $(if ($params[$Matches[1]]) { "Parametry: $($params[$Matches[1]])" } else { '' }) "[$section] $($e[0]) = $($e[1])"
            }
        }
    }

    function ConvertFrom-FolderRedirection([string]$Path) {
        $known = @{
            'B4BFCC3A-DB2C-424C-B029-7FE99A87C641' = 'Pulpit'; 'FDD39AD0-238F-46AF-ADB4-6C85480369C7' = 'Dokumenty'; '374DE290-123F-4565-9164-39C4925E467B' = 'Pobrane'; '33E28130-4E1E-4676-835A-98395C3BC3BB' = 'Obrazy'
            '3EB685DB-65F9-4CF6-A03A-E3EF65729F3D' = 'AppData (Roaming)'; '1777F761-68AD-4D8A-87BD-30B759FA33DD' = 'Ulubione'; '4BD8D571-6D19-48D3-BE97-422220080E43' = 'Muzyka'; '18989B1D-99B5-455B-841C-AB7C74E4DDFC' = 'Wideo'; '625B53C3-AB48-4EC1-BA1F-A1EF4146FC19' = 'Menu Start'
        }
        $ini = Read-IniFile $Path
        foreach ($section in $ini.Keys) {
            foreach ($e in $ini[$section]) {
                $id = Get-GuidFromText $(if ($section -match $script:GuidPattern) { $section } else { $e[0] })
                $folder = if ($id -and $known.ContainsKey($id)) { $known[$id] } else { $section }
                $value = $e[1]; $name = $e[0]
                if ($name -match '(?i)^FullPath$') { $name = 'Ścieżka docelowa' }
                elseif ($name -match '^(S-1-[\d-]+)$') { $name = Resolve-SidName $name }
                New-Setting 'Użytkownik' "Przekierowanie folderów / $folder" $name 'Zdefiniowano' $value "[$section] $($e[0]) = $($e[1])"
            }
        }
    }

    $script:GppNames = @{
        Groups = 'Użytkownicy i grupy lokalne'; Drives = 'Mapowania dysków'; Files = 'Pliki'; Folders = 'Foldery'; Registry = 'Rejestr'; Shortcuts = 'Skróty'; Printers = 'Drukarki'; ScheduledTasks = 'Zaplanowane zadania'
        Services = 'Usługi'; EnvironmentVariables = 'Zmienne środowiskowe'; IniFiles = 'Pliki INI'; NetworkShares = 'Udziały sieciowe'; DataSources = 'Źródła danych'; Devices = 'Urządzenia'; FolderOptions = 'Opcje folderów'
        InternetSettings = 'Ustawienia internetowe'; NetworkOptions = 'Opcje sieci'; PowerOptions = 'Opcje zasilania'; RegionalOptions = 'Opcje regionalne'; StartMenuTaskbar = 'Menu Start'
    }

    function Format-XmlFlat($Node, [string]$Path = '') {
        # Element preferencji jako wiersze «ścieżka: wartość»; hasła nie są pokazywane
        foreach ($a in $Node.Attributes) {
            if ($a.Name -eq 'clsid' -or $a.Name -like 'xmlns*' -or -not $a.Value) { continue }
            $v = if ($a.Name -eq 'cpassword') { '(ukryte hasło)' } else { $a.Value }
            '{0}{1}: {2}' -f $Path, $a.Name, $v
        }
        foreach ($c in $Node.ChildNodes) {
            if ($c.NodeType -eq 'Element') { Format-XmlFlat $c "$Path$($c.LocalName) / " }
            elseif ($c.NodeType -eq 'Text' -and $c.Value.Trim()) { '{0}{1}' -f ($Path -replace ' / $', ': '), $c.Value.Trim() }
        }
    }

    function Format-GppFilter($Node, [int]$Depth = 0) {
        $first = $true
        foreach ($c in $Node.ChildNodes) {
            if ($c.NodeType -ne 'Element') { continue }
            $attrs = @(foreach ($a in $c.Attributes) { if ($a.Name -notin 'bool', 'not', 'sid', 'hidden' -and $a.Value) { "$($a.Name)=$($a.Value)" } }) -join ', '
            $op = if ($first) { '' } elseif ($c.GetAttribute('bool') -eq 'OR') { 'LUB ' } else { 'ORAZ ' }
            '{0}{1}{2}{3}: {4}' -f ('  ' * $Depth), $op, $(if ($c.GetAttribute('not') -eq '1') { 'NIE ' }), ($c.LocalName -replace '^Filter', ''), $attrs
            $first = $false
            Format-GppFilter $c ($Depth + 1)
        }
    }

    function ConvertFrom-GppXml([string]$Path, [string]$Scope, $Errors) {
        $doc = Read-XmlFile $Path
        $folder = [System.IO.Path]::GetFileName([System.IO.Path]::GetDirectoryName($Path))
        $cat = 'Preferencje / ' + $(if ($script:GppNames.ContainsKey($folder)) { $script:GppNames[$folder] } else { $folder })
        $actions = @{ C = 'Utwórz'; R = 'Zastąp'; U = 'Aktualizuj'; D = 'Usuń' }
        foreach ($item in $doc.SelectNodes('//*[*[local-name()="Properties"]]')) {
            $props = Get-XmlChild $item 'Properties'
            $off = $false
            for ($p = $item; $p -and $p.NodeType -eq 'Element'; $p = $p.ParentNode) { if ($p.GetAttribute('disabled') -eq '1') { $off = $true } }
            $action = $props.GetAttribute('action')
            $state = if ($off) { 'Element wyłączony' } elseif ($actions.ContainsKey($action)) { $actions[$action] } else { 'Ustawione' }
            $value = @(Format-XmlFlat $props | Where-Object { $_ -notmatch '^action: ' })
            $filter = Get-XmlChild $item 'Filters'
            if ($filter) { $value += 'Filtrowanie na poziomie elementu:'; $value += @(Format-GppFilter $filter 1) }
            $name = @($item.GetAttribute('name'), $item.LocalName | Where-Object { $_ })[0]
            if ($props.GetAttribute('cpassword')) { [void]$Errors.Add("CPASSWORD:$cat – $name") }
            if ($folder -eq 'Registry') { $name = '{0}\{1} ! {2}' -f $props.GetAttribute('hive'), $props.GetAttribute('key'), $props.GetAttribute('name') }
            New-Setting $Scope $cat $name $state ($value -join "`n") "$([System.IO.Path]::GetFileName($Path)), zmieniono: $($item.GetAttribute('changed'))"
        }
    }

    function Import-GpoFolder {
        # Wszystkie pliki GPO: znane formaty rozkodowane, pozostałe wymienione jako nierozpoznane
        param($Gpo, $Errors)
        Import-AdmxIndex -Path $script:AdmxPath -Language $script:AdmxLanguage
        Set-EngineStatus 'Odczyt ustawień z plików GPO…'
        $root = (Get-Item -LiteralPath $Gpo.Folder -Force).FullName.TrimEnd('\', '/')
        $settings = New-Object System.Collections.ArrayList
        $files = New-Object System.Collections.ArrayList
        $denied = @()
        $all = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue -ErrorVariable denied | Sort-Object FullName)
        foreach ($d in $denied) { [void]$Errors.Add("SYSVOL: $($d.Exception.Message)") }
        foreach ($f in $all) {
            $rel = $f.FullName.Substring($root.Length + 1) -replace '/', '\'
            $scope = if ($rel -match '^User\\') { 'Użytkownik' } else { 'Komputer' }
            $status = 'Odczytany'
            $rows = @()
            try {
                switch -Regex ($rel) {
                    '^GPT\.INI$' {
                        foreach ($s in (Read-IniFile $f.FullName).Values) {
                            foreach ($e in $s) {
                                if ($e[0] -eq 'Version') { $v = [int64]$e[1]; $Gpo.SysvolComputerVersion = [int]($v -band 0xFFFF); $Gpo.SysvolUserVersion = [int](($v -shr 16) -band 0xFFFF) }
                            }
                        }
                        break
                    }
                    '^GPO\.cmt$' { $Gpo.Comment = [System.IO.File]::ReadAllText($f.FullName, [System.Text.Encoding]::Unicode).Trim([char]0xFEFF, [char]0, ' '); break }
                    '^(Machine|User)\\Registry\.pol$' { $rows = @(ConvertFrom-RegistryPol $f.FullName $scope); break }
                    '^Machine\\Microsoft\\Windows NT\\SecEdit\\GptTmpl\.inf$' { $rows = @(ConvertFrom-GptTmpl $f.FullName); break }
                    '^Machine\\Microsoft\\Windows NT\\Audit\\audit\.csv$' { $rows = @(ConvertFrom-AuditCsv $f.FullName); break }
                    '^(Machine|User)\\Preferences\\[^\\]+\\[^\\]+\.xml$' { $rows = @(ConvertFrom-GppXml $f.FullName $scope $Errors); break }
                    '^(Machine|User)\\Scripts\\(ps)?scripts\.ini$' { $rows = @(ConvertFrom-ScriptsIni $f.FullName $scope); break }
                    '^User\\Documents & Settings\\fdeploy1?\.ini$' { $rows = @(ConvertFrom-FolderRedirection $f.FullName); break }
                    default { $status = 'Bez analizy' }
                }
                foreach ($r in $rows) { [void]$settings.Add($r) }
            }
            catch { $status = 'Błąd odczytu'; [void]$Errors.Add("${rel}: $($_.Exception.Message)") }
            [void]$files.Add([pscustomobject]@{ Path = $rel; Size = $f.Length; Changed = $f.LastWriteTime; Status = $status; Settings = $rows.Count })
        }
        $Gpo.Settings = $settings.ToArray()
        $Gpo.Files = $files.ToArray()
    }
    #endregion

    #region Problemy
    function Get-GpoIssues {
        param($Gpo, $Errors, [bool]$SysvolReachable = $true, [bool]$AclRead = $false)
        $out = { param($sev, $text, $hint) [pscustomobject]@{ Severity = $sev; Problem = $text; Hint = $hint } }
        $comp = @($Gpo.Settings | Where-Object { $_.Scope -eq 'Komputer' }).Count
        $user = @($Gpo.Settings | Where-Object { $_.Scope -eq 'Użytkownik' }).Count
        foreach ($e in $Errors) {
            if ($e -like 'CPASSWORD:*') { & $out 'Wysokie' "Hasło zapisane w preferencjach: $($e.Substring(10))" 'Klucz szyfrujący cpassword jest publicznie znany (MS14-025). Usuń element i zmień to hasło.' }
            else { & $out 'Średnie' "Nie odczytano: $e" 'Pokazane dane mogą być niepełne. Sprawdź uprawnienia do odczytu.' }
        }
        if ($Gpo.Flags -band 2 -and $comp) { & $out 'Średnie' "Część komputera jest wyłączona, a ma ustawienia ($comp)" 'Te ustawienia są pomijane.' }
        if ($Gpo.Flags -band 1 -and $user) { & $out 'Średnie' "Część użytkownika jest wyłączona, a ma ustawienia ($user)" 'Te ustawienia są pomijane.' }
        if ($Gpo.Source -ne 'AD') { return }
        if (-not $SysvolReachable) { & $out 'Wysokie' 'Folder SYSVOL jest niedostępny' 'Pokazane są tylko dane z AD. Sprawdź dostęp do kontrolera.' }
        elseif (-not $Gpo.Files.Count) { & $out 'Wysokie' 'Brak folderu GPO w SYSVOL albo jest pusty' 'GPO nie zostanie zastosowany. Sprawdź replikację SYSVOL albo przywróć GPO z kopii.' }
        elseif ($null -eq $Gpo.SysvolComputerVersion) { & $out 'Wysokie' 'Brak pliku GPT.INI lub numeru wersji' 'Przywróć GPO z kopii zapasowej.' }
        elseif ($Gpo.SysvolComputerVersion -ne $Gpo.ComputerVersion -or $Gpo.SysvolUserVersion -ne $Gpo.UserVersion) { & $out 'Średnie' 'Wersja w AD różni się od wersji w SYSVOL' 'Replikacja jest w toku albo zatrzymana.' }
        if ($SysvolReachable -and -not $comp -and -not $user -and -not $Errors.Count) { & $out 'Niskie' 'GPO nie ma rozpoznanych ustawień' 'Pusty GPO tylko wydłuża przetwarzanie zasad. Przed usunięciem sprawdź widok «Pliki».' }
        $active = @($Gpo.Links | Where-Object { $_.Enabled })
        if (-not $Gpo.Links.Count) { & $out 'Niskie' 'GPO nie jest podlinkowany w tej domenie ani w lokacjach' 'Nigdzie tu nie działa. Linków z innych domen program nie sprawdza.' }
        elseif (-not $active.Count) { & $out 'Niskie' 'Wszystkie linki są wyłączone' 'GPO nigdzie nie działa.' }
        if (($Gpo.Flags -band 3) -eq 3) { & $out 'Niskie' 'GPO jest całkowicie wyłączony' 'Ustawienia nie są stosowane.' }
        if ($Gpo.WmiFilter -and $Gpo.WmiFilter.Missing) { & $out 'Średnie' "Przypisany filtr WMI nie istnieje ({$($Gpo.WmiFilter.Id)})" 'Odłącz filtr albo utwórz go ponownie.' }
        if ($AclRead) {
            $allow = @($Gpo.Permissions | Where-Object { -not $_.Deny })
            # SYSTEM ma prawa do obiektu, ale zasady przetwarza konto komputera
            if (-not @($allow | Where-Object { $_.Apply -and $_.Sid -ne 'S-1-5-18' }).Count) { & $out 'Średnie' 'Nikt nie ma prawa «Stosowanie zasad grupy»' 'Filtrowanie zabezpieczeń jest puste, więc GPO nie działa.' }
            if ($user -and -not @($allow | Where-Object { $_.Read -and ($_.Sid -in 'S-1-5-11', 'S-1-1-0' -or $_.Sid -match '^S-1-5-21-.*-515$') }).Count) { & $out 'Średnie' 'Komputery mogą nie mieć prawa odczytu GPO (MS16-072)' 'Ustawienia użytkownika mogą nie działać. Zwykle wystarczy Odczyt dla «Użytkownicy uwierzytelnieni» lub «Komputery domeny».' }
            foreach ($p in @($allow | Where-Object { $_.Edit -and ($_.Sid -in 'S-1-1-0', 'S-1-5-11', 'S-1-5-7', 'S-1-5-32-545' -or $_.Sid -match '^S-1-5-21-.*-(513|515)$') })) { & $out 'Wysokie' "Szeroka grupa może edytować GPO: $($p.Name)" 'Edycja GPO pozwala uruchomić dowolny kod na objętych nim komputerach.' }
        }
    }
    #endregion

    #region Tryb offline (kopie zapasowe GPMC, skopiowany folder Policies)
    function Get-OfflineGpoList([string]$Path) {
        # Folder jednego GPO, folder kopii GPMC albo folder z wieloma takimi folderami
        $item = Get-Item -LiteralPath $Path -Force
        $test = {
            param($d)
            $content = $d.FullName
            $backup = Join-Path (Join-Path $d.FullName 'DomainSysvol') 'GPO'
            if (Test-Path -LiteralPath $backup) { $content = $backup }
            elseif (-not @('GPT.INI', 'Machine', 'User' | Where-Object { Test-Path -LiteralPath (Join-Path $d.FullName $_) }).Count) { return }
            $g = New-GpoRecord
            $g.Source = 'Folder'; $g.Folder = $content; $g.Name = $d.Name; $g.Guid = Get-GuidFromText $d.Name; $g.Changed = $d.LastWriteTime; $g.Status = 'Nieznany (tylko pliki)'
            $info = Join-Path $d.FullName 'bkupInfo.xml'
            if (Test-Path -LiteralPath $info) {
                $x = (Read-XmlFile $info).DocumentElement
                $n = Get-XmlChild $x 'GPODisplayName'; if ($n) { $g.Name = $n.InnerText }
                $n = Get-XmlChild $x 'GPOGuid'; if ($n) { $g.Guid = Get-GuidFromText $n.InnerText }
                $n = Get-XmlChild $x 'GPODomain'; if ($n) { $g.Domain = $n.InnerText }
                $g.Source = 'Kopia GPMC'
            }
            $g
        }
        $one = & $test $item
        if ($one) { return $one }
        foreach ($d in @(Get-ChildItem -LiteralPath $item.FullName -Directory -Force)) { & $test $d }
    }

    function Get-OfflineGpoDetail([string]$Folder, $Record = $null) {
        $g = if ($Record) { $Record } else { @(Get-OfflineGpoList $Folder)[0] }
        if (-not $g) { throw "To nie jest folder GPO: $Folder" }
        $errors = New-Object System.Collections.ArrayList
        Import-GpoFolder -Gpo $g -Errors $errors
        $g.Issues = @(Get-GpoIssues -Gpo $g -Errors $errors)
        return $g
    }
    #endregion

    #region Porównanie i przeszukiwanie
    function Compare-GpoSettings($Left, $Right) {
        $index = {
            param($gpo)
            $h = [ordered]@{}
            foreach ($s in $gpo.Settings) {
                $k = '{0}|{1}|{2}' -f $s.Scope, $s.Category, $s.Name
                $n = 1; $u = $k; while ($h.Contains($u)) { $n++; $u = "$k|$n" }      # np. kilka elementów preferencji o tej samej nazwie
                $h[$u] = $s
            }
            $h
        }
        $a = & $index $Left; $b = & $index $Right
        foreach ($k in @(@($a.Keys) + @($b.Keys) | Select-Object -Unique)) {
            $l = $a[$k]; $r = $b[$k]; $any = if ($l) { $l } else { $r }
            $lt = if ($l) { (@($l.State, $l.Value) | Where-Object { $_ }) -join "`n" } else { '' }
            $rt = if ($r) { (@($r.State, $r.Value) | Where-Object { $_ }) -join "`n" } else { '' }
            $result = if (-not $r) { 'Tylko w pierwszym' } elseif (-not $l) { 'Tylko w drugim' } elseif ($lt -ceq $rt) { 'Takie samo' } else { 'Różne wartości' }
            [pscustomobject]@{ Result = $result; Scope = $any.Scope; Category = $any.Category; Name = $any.Name; Left = $lt; Right = $rt }
        }
    }

    function Get-SettingSearchText($S) { return ($S.Scope, $S.Category, $S.Name, $S.State, $S.Value, $S.Raw, $(if ($S.Explain -like 'Nazwa angielska:*') { $S.Explain })) -join ' ' }

    function Test-TextMatch([string]$Text, [string]$Query) {
        # Wszystkie słowa muszą wystąpić; słowo z minusem wyklucza
        foreach ($w in @($Query -split '\s+' | Where-Object { $_ })) {
            $not = $w.Length -gt 1 -and $w[0] -eq '-'
            if ($not) { $w = $w.Substring(1) }
            if (($Text.IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -ge 0) -eq $not) { return $false }
        }
        return $true
    }
    #endregion
}
#endregion

#region Motyw (wspólny z Domain Ops i Helpdesk Tools)
$script:ThemeXaml = @'
<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                    xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
  <SolidColorBrush x:Key="BgBrush" Color="#0F1318"/>
  <SolidColorBrush x:Key="PanelBrush" Color="#12171D"/>
  <SolidColorBrush x:Key="PanelBorderBrush" Color="#1E242E"/>
  <SolidColorBrush x:Key="CardBrush" Color="#161B22"/>
  <SolidColorBrush x:Key="CardBorderBrush" Color="#242B36"/>
  <SolidColorBrush x:Key="FieldBrush" Color="#1B212A"/>
  <SolidColorBrush x:Key="FieldBorderBrush" Color="#2A323F"/>
  <SolidColorBrush x:Key="HoverBrush" Color="#1A2029"/>
  <SolidColorBrush x:Key="SelectedBrush" Color="#1A2640"/>
  <SolidColorBrush x:Key="SelectedBorderBrush" Color="#2F4478"/>
  <SolidColorBrush x:Key="TextBrush" Color="#E4E8EF"/>
  <SolidColorBrush x:Key="MutedBrush" Color="#8791A5"/>
  <SolidColorBrush x:Key="FaintBrush" Color="#5E6779"/>
  <SolidColorBrush x:Key="AccentBrush" Color="#3E6FE0"/>
  <SolidColorBrush x:Key="FocusBrush" Color="#4C7DF0"/>
  <SolidColorBrush x:Key="OkBrush" Color="#5EE3AE"/>
  <SolidColorBrush x:Key="WarnBrush" Color="#FFC46B"/>
  <SolidColorBrush x:Key="CritBrush" Color="#FF7A86"/>
  <SolidColorBrush x:Key="InfoBrush" Color="#8CC0FF"/>

  <Style x:Key="Card" TargetType="Border">
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="BorderBrush" Value="#242B36"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="10"/>
    <Setter Property="Padding" Value="16,14"/>
  </Style>

  <Style x:Key="Glyph" TargetType="TextBlock">
    <Setter Property="FontFamily" Value="Segoe Fluent Icons, Segoe MDL2 Assets"/>
    <Setter Property="FontSize" Value="14"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
  </Style>

  <Style x:Key="ScrollThumb" TargetType="Thumb">
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Thumb">
          <Border CornerRadius="4" Background="#39414F"/>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ScrollBar">
    <Setter Property="Width" Value="10"/>
    <Setter Property="MinWidth" Value="10"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ScrollBar">
          <Grid Background="Transparent">
            <Track x:Name="PART_Track" IsDirectionReversed="True">
              <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}" Margin="2"/></Track.Thumb>
            </Track>
          </Grid>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
    <Style.Triggers>
      <Trigger Property="Orientation" Value="Horizontal">
        <Setter Property="Width" Value="Auto"/>
        <Setter Property="MinWidth" Value="0"/>
        <Setter Property="Height" Value="10"/>
        <Setter Property="MinHeight" Value="10"/>
        <Setter Property="Template">
          <Setter.Value>
            <ControlTemplate TargetType="ScrollBar">
              <Grid Background="Transparent">
                <Track x:Name="PART_Track" IsDirectionReversed="False">
                  <Track.Thumb><Thumb Style="{StaticResource ScrollThumb}" Margin="2"/></Track.Thumb>
                </Track>
              </Grid>
            </ControlTemplate>
          </Setter.Value>
        </Setter>
      </Trigger>
    </Style.Triggers>
  </Style>

  <Style TargetType="Button">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#2A323F"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="12,5"/>
    <Setter Property="MinHeight" Value="30"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Button">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsPressed" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.8"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="PrimaryButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Background" Value="#3E6FE0"/>
    <Setter Property="BorderBrush" Value="#3E6FE0"/>
    <Setter Property="Foreground" Value="White"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#5582EC"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="DangerButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Foreground" Value="#FF8A95"/>
    <Setter Property="BorderBrush" Value="#4A2A32"/>
    <Setter Property="Background" Value="#21181C"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#3A1F26"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="GhostButton" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="BorderBrush" Value="Transparent"/>
    <Setter Property="Foreground" Value="#AEB6C4"/>
    <Setter Property="Padding" Value="8,4"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True">
        <Setter Property="Background" Value="#1E252F"/>
        <Setter Property="Foreground" Value="#E4E8EF"/>
      </Trigger>
    </Style.Triggers>
  </Style>

  <Style TargetType="TextBox">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#2A323F"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="Padding" Value="6,4"/>
    <Setter Property="MinHeight" Value="30"/>
    <Setter Property="CaretBrush" Value="#E4E8EF"/>
    <Setter Property="SelectionBrush" Value="#3E6FE0"/>
    <Setter Property="VerticalContentAlignment" Value="Center"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="TextBox">
          <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                  BorderThickness="{TemplateBinding BorderThickness}" CornerRadius="7">
            <Grid>
              <!-- Padding pola TextBox stosuje sam do tekstu - szablon nie dodaje go drugi raz -->
              <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
              <Border Margin="{TemplateBinding Padding}" IsHitTestVisible="False">
                <TextBlock x:Name="wm" Text="{TemplateBinding Tag}" Foreground="#5E6779" Margin="2,0,0,0"
                           VerticalAlignment="{TemplateBinding VerticalContentAlignment}" Visibility="Collapsed"/>
              </Border>
            </Grid>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="Text" Value=""><Setter TargetName="wm" Property="Visibility" Value="Visible"/></Trigger>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#39445A"/></Trigger>
            <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="MultiText" TargetType="TextBox" BasedOn="{StaticResource {x:Type TextBox}}">
    <Setter Property="AcceptsReturn" Value="True"/>
    <Setter Property="AcceptsTab" Value="True"/>
    <Setter Property="TextWrapping" Value="NoWrap"/>
    <Setter Property="VerticalContentAlignment" Value="Stretch"/>
    <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
    <Setter Property="HorizontalScrollBarVisibility" Value="Auto"/>
    <Setter Property="FontFamily" Value="Consolas"/>
    <Setter Property="FontSize" Value="12.5"/>
  </Style>
  <Style x:Key="ReadOnlyText" TargetType="TextBox" BasedOn="{StaticResource MultiText}">
    <Setter Property="IsReadOnly" Value="True"/>
    <Setter Property="AcceptsTab" Value="False"/>
    <Setter Property="TextWrapping" Value="Wrap"/>
    <Setter Property="HorizontalScrollBarVisibility" Value="Disabled"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="BorderThickness" Value="0"/>
  </Style>


  <Style TargetType="ComboBox">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="MinHeight" Value="30"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ComboBox">
          <Grid>
            <ToggleButton Focusable="False" ClickMode="Press"
                          IsChecked="{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}">
              <ToggleButton.Template>
                <ControlTemplate TargetType="ToggleButton">
                  <Border x:Name="bd" Background="#1B212A" BorderBrush="#2A323F" BorderThickness="1" CornerRadius="7">
                    <Path HorizontalAlignment="Right" VerticalAlignment="Center" Margin="0,0,11,0"
                          Data="M 0 0 L 4 4 L 8 0" Stroke="#8791A5" StrokeThickness="1.6"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="bd" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate>
              </ToggleButton.Template>
            </ToggleButton>
            <ContentPresenter IsHitTestVisible="False" Margin="9,0,28,0" VerticalAlignment="Center"
                              Content="{TemplateBinding SelectionBoxItem}"
                              ContentTemplate="{TemplateBinding SelectionBoxItemTemplate}"/>
            <Popup IsOpen="{TemplateBinding IsDropDownOpen}" Placement="Bottom" AllowsTransparency="True"
                   Focusable="False" PopupAnimation="Fade">
              <Border Background="#1B212A" BorderBrush="#2F3846" BorderThickness="1" CornerRadius="7" Margin="0,3,0,0" Padding="3"
                      MinWidth="{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}" MaxHeight="380">
                <ScrollViewer>
                  <StackPanel IsItemsHost="True"/>
                </ScrollViewer>
              </Border>
            </Popup>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ComboBoxItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Padding" Value="10,6"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ComboBoxItem">
          <Border x:Name="bd" Background="Transparent" CornerRadius="5" Padding="{TemplateBinding Padding}">
            <ContentPresenter/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsSelected" Value="True"><Setter TargetName="bd" Property="Background" Value="#22304D"/></Trigger>
            <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="bd" Property="Background" Value="#2C3B5E"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style TargetType="CheckBox">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="CheckBox">
          <Grid Background="Transparent">
            <Grid.ColumnDefinitions>
              <ColumnDefinition Width="Auto"/>
              <ColumnDefinition Width="*"/>
            </Grid.ColumnDefinitions>
            <!-- 16 px: całe piksele przy skalowaniu 125/150/175% (17 px bywało przycinane od dołu) -->
            <Border x:Name="box" Width="16" Height="16" Margin="0,1" CornerRadius="4" BorderThickness="1" BorderBrush="#3A4352" Background="#1B212A" VerticalAlignment="Center">
              <Grid>
                <Path x:Name="mark" Data="M 3 7.2 L 5.8 10 L 11 4.2" Stroke="White" StrokeThickness="2" Visibility="Collapsed"
                      StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
                <Rectangle x:Name="dash" Width="8" Height="2" Fill="White" Visibility="Collapsed" HorizontalAlignment="Center" VerticalAlignment="Center"/>
              </Grid>
            </Border>
            <ContentPresenter x:Name="cp" Grid.Column="1" Margin="8,0,0,0" VerticalAlignment="Center"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="Content" Value="{x:Null}"><Setter TargetName="cp" Property="Margin" Value="0"/></Trigger>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="box" Property="BorderBrush" Value="#4C7DF0"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="box" Property="Background" Value="#3E6FE0"/>
              <Setter TargetName="box" Property="BorderBrush" Value="#3E6FE0"/>
              <Setter TargetName="mark" Property="Visibility" Value="Visible"/>
            </Trigger>
            <Trigger Property="IsChecked" Value="{x:Null}">
              <Setter TargetName="box" Property="Background" Value="#2C4A8F"/>
              <Setter TargetName="box" Property="BorderBrush" Value="#3E6FE0"/>
              <Setter TargetName="dash" Property="Visibility" Value="Visible"/>
            </Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style x:Key="SegmentHost" TargetType="Border">
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="BorderBrush" Value="#242B36"/>
    <Setter Property="BorderThickness" Value="1"/>
    <Setter Property="CornerRadius" Value="8"/>
    <Setter Property="Padding" Value="2"/>
  </Style>

  <Style x:Key="WorkspaceTab" TargetType="RadioButton">
    <Setter Property="Foreground" Value="#8791A5"/>
    <Setter Property="Padding" Value="14,7"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="RadioButton">
          <Border x:Name="b" Background="Transparent" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ContentPresenter VerticalAlignment="Center"/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="#E4E8EF"/></Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1F2B47"/>
              <Setter Property="Foreground" Value="#FFFFFF"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style x:Key="NavItem" TargetType="RadioButton">
    <Setter Property="Foreground" Value="#AEB6C4"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Margin" Value="0,1"/>
    <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="RadioButton">
          <Grid>
            <Border x:Name="b" Background="Transparent" CornerRadius="7" Padding="10,7">
              <ContentPresenter VerticalAlignment="Center"/>
            </Border>
            <Border x:Name="bar" Width="3" CornerRadius="2" Background="#4C7DF0" HorizontalAlignment="Left" Margin="0,8" Visibility="Hidden"/>
          </Grid>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1A2029"/>
              <Setter Property="Foreground" Value="#E4E8EF"/>
            </Trigger>
            <Trigger Property="IsChecked" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1A2640"/>
              <Setter TargetName="bar" Property="Visibility" Value="Visible"/>
              <Setter Property="Foreground" Value="#FFFFFF"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="NavHeader" TargetType="TextBlock">
    <Setter Property="Foreground" Value="#5E6779"/>
    <Setter Property="FontSize" Value="11"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="Margin" Value="10,14,0,5"/>
  </Style>

  <Style x:Key="ItemCard" TargetType="ListBoxItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Padding" Value="8,6"/>
    <Setter Property="Margin" Value="0,1"/>
    <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ListBoxItem">
          <Border x:Name="b" Background="Transparent" BorderBrush="Transparent" BorderThickness="1" CornerRadius="7" Padding="{TemplateBinding Padding}">
            <ContentPresenter/>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Background" Value="#1A2029"/></Trigger>
            <Trigger Property="IsSelected" Value="True">
              <Setter TargetName="b" Property="Background" Value="#1A2640"/>
              <Setter TargetName="b" Property="BorderBrush" Value="#2F4478"/>
            </Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="ListBox">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="ItemContainerStyle" Value="{StaticResource ItemCard}"/>
    <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Disabled"/>
    <Setter Property="VirtualizingPanel.IsVirtualizing" Value="True"/>
    <Setter Property="VirtualizingPanel.VirtualizationMode" Value="Recycling"/>
  </Style>

  <Style TargetType="ProgressBar">
    <Setter Property="Background" Value="#262D39"/>
    <Setter Property="Foreground" Value="#4C7DF0"/>
    <Setter Property="Height" Value="6"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ProgressBar">
          <Grid>
            <Border x:Name="PART_Track" CornerRadius="3" Background="{TemplateBinding Background}"/>
            <Border x:Name="PART_Indicator" CornerRadius="3" Background="{TemplateBinding Foreground}" HorizontalAlignment="Left"/>
          </Grid>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style x:Key="GridCell" TargetType="DataGridCell">
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="DataGridCell">
          <Border Background="{TemplateBinding Background}" Padding="10,4">
            <ContentPresenter VerticalAlignment="Center"/>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
    <Style.Triggers>
      <Trigger Property="IsSelected" Value="True">
        <Setter Property="Background" Value="#233354"/>
        <Setter Property="Foreground" Value="#FFFFFF"/>
      </Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="GridRow" TargetType="DataGridRow">
    <Style.Triggers>
      <DataTrigger Binding="{Binding [__flag]}" Value="crit"><Setter Property="Foreground" Value="#FF7A86"/></DataTrigger>
      <DataTrigger Binding="{Binding [__flag]}" Value="warn"><Setter Property="Foreground" Value="#FFC46B"/></DataTrigger>
      <DataTrigger Binding="{Binding [__flag]}" Value="muted"><Setter Property="Foreground" Value="#7B8496"/></DataTrigger>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#1D2430"/></Trigger>
    </Style.Triggers>
  </Style>
  <Style x:Key="GridHeader" TargetType="DataGridColumnHeader">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="Foreground" Value="#8791A5"/>
    <Setter Property="FontWeight" Value="SemiBold"/>
    <Setter Property="FontSize" Value="12"/>
    <Setter Property="Padding" Value="10,8"/>
    <Setter Property="BorderBrush" Value="#252C38"/>
    <Setter Property="BorderThickness" Value="0,0,1,1"/>
  </Style>
  <Style x:Key="DarkGrid" TargetType="DataGrid">
    <Style.Resources>
      <SolidColorBrush x:Key="{x:Static SystemColors.ControlBrushKey}" Color="#161B22"/>
    </Style.Resources>
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="Foreground" Value="#D5DAE3"/>
    <Setter Property="RowBackground" Value="#161B22"/>
    <Setter Property="AlternatingRowBackground" Value="#181E26"/>
    <Setter Property="BorderThickness" Value="0"/>
    <Setter Property="GridLinesVisibility" Value="Horizontal"/>
    <Setter Property="HorizontalGridLinesBrush" Value="#1F2530"/>
    <Setter Property="HeadersVisibility" Value="Column"/>
    <Setter Property="IsReadOnly" Value="True"/>
    <Setter Property="CanUserAddRows" Value="False"/>
    <Setter Property="CanUserDeleteRows" Value="False"/>
    <Setter Property="CanUserResizeRows" Value="False"/>
    <Setter Property="SelectionMode" Value="Extended"/>
    <Setter Property="SelectionUnit" Value="FullRow"/>
    <Setter Property="ClipboardCopyMode" Value="IncludeHeader"/>
    <Setter Property="MinRowHeight" Value="28"/>
    <Setter Property="FontSize" Value="12.5"/>
    <Setter Property="EnableRowVirtualization" Value="True"/>
    <!-- Bez wirtualizacji kolumn: nagłówki są elementami okna (nazwa i lejek filtra), a ponownie używany kontener
         nagłówka przy przewijaniu w poziomie potrafi zgubić taki element - kolumna zostaje bez nazwy -->
    <Setter Property="EnableColumnVirtualization" Value="False"/>
    <Setter Property="VirtualizingPanel.VirtualizationMode" Value="Recycling"/>
    <Setter Property="ColumnHeaderStyle" Value="{StaticResource GridHeader}"/>
    <Setter Property="CellStyle" Value="{StaticResource GridCell}"/>
    <Setter Property="RowStyle" Value="{StaticResource GridRow}"/>
  </Style>

  <Style TargetType="ContextMenu">
    <Setter Property="Background" Value="#1B212A"/>
    <Setter Property="BorderBrush" Value="#2F3846"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ContextMenu">
          <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="8" Padding="4">
            <StackPanel IsItemsHost="True" KeyboardNavigation.DirectionalNavigation="Cycle"/>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType="MenuItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Cursor" Value="Hand"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="MenuItem">
          <Border x:Name="b" Background="Transparent" CornerRadius="6" Padding="8,6" MinWidth="200">
            <Grid>
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="26"/>
                <ColumnDefinition Width="*"/>
              </Grid.ColumnDefinitions>
              <ContentPresenter ContentSource="Icon" VerticalAlignment="Center" TextElement.Foreground="#8791A5"/>
              <ContentPresenter Grid.Column="1" ContentSource="Header" VerticalAlignment="Center"/>
            </Grid>
          </Border>
          <ControlTemplate.Triggers>
            <Trigger Property="IsHighlighted" Value="True"><Setter TargetName="b" Property="Background" Value="#24304A"/></Trigger>
            <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key="MenuSeparator" TargetType="Separator">
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="Separator">
          <Border Height="1" Background="#2A323F" Margin="6,4"/>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style TargetType="ToolTip">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Template">
      <Setter.Value>
        <ControlTemplate TargetType="ToolTip">
          <Border Background="#232A35" BorderBrush="#2F3846" BorderThickness="1" CornerRadius="6" Padding="9,6" MaxWidth="460">
            <ContentPresenter>
              <ContentPresenter.Resources>
                <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style>
              </ContentPresenter.Resources>
            </ContentPresenter>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>

  <Style TargetType="TreeView">
    <Style.Resources>
      <SolidColorBrush x:Key="{x:Static SystemColors.HighlightBrushKey}" Color="#2A3B63"/>
      <SolidColorBrush x:Key="{x:Static SystemColors.HighlightTextBrushKey}" Color="#FFFFFF"/>
      <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightBrushKey}" Color="#24304A"/>
      <SolidColorBrush x:Key="{x:Static SystemColors.InactiveSelectionHighlightTextBrushKey}" Color="#FFFFFF"/>
    </Style.Resources>
    <Setter Property="Background" Value="#161B22"/>
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="BorderBrush" Value="#242B36"/>
    <Setter Property="Padding" Value="6"/>
  </Style>
  <Style TargetType="TreeViewItem">
    <Setter Property="Foreground" Value="#E4E8EF"/>
    <Setter Property="Padding" Value="4,3"/>
  </Style>

  <Style TargetType="GridSplitter">
    <Setter Property="Background" Value="Transparent"/>
    <Setter Property="Focusable" Value="False"/>
    <Style.Triggers>
      <Trigger Property="IsMouseOver" Value="True"><Setter Property="Background" Value="#2F4478"/></Trigger>
    </Style.Triggers>
  </Style>

  <Style x:Key="Chip" TargetType="Border">
    <Setter Property="Background" Value="#1E252F"/>
    <Setter Property="CornerRadius" Value="9"/>
    <Setter Property="Padding" Value="9,2"/>
    <Setter Property="Margin" Value="0,0,6,0"/>
    <Setter Property="VerticalAlignment" Value="Center"/>
  </Style>
</ResourceDictionary>
'@

$script:LightColorMap = @{
    # Tła: okno, panele, karty, pola, najechanie, zaznaczenie
    '#0F1318' = '#EEF1F5'; '#12171D' = '#F7F8FA'; '#141A22' = '#F4F6F9'; '#161B22' = '#FFFFFF'; '#181E26' = '#F6F8FA'
    '#1A2029' = '#EBEFF5'; '#1B212A' = '#FFFFFF'; '#1B2130' = '#F1F4F9'; '#1B2333' = '#EDF2FB'; '#1D2430' = '#EFF2F6'
    '#1E252F' = '#EBEEF3'; '#1E2530' = '#EBEEF3'; '#1F2530' = '#E7EBF0'; '#202A3B' = '#FFFFFF'; '#222935' = '#E3E7ED'
    '#232A35' = '#E1E6ED'; '#252C38' = '#DFE4EB'; '#262D39' = '#D9DFE7'; '#28303D' = '#D5DBE4'
    # Linie i obramowania
    '#1E242E' = '#DDE2EA'; '#242B36' = '#DCE1E8'; '#2A323F' = '#C8D0DB'; '#2A3342' = '#C8D0DB'; '#2F3846' = '#C3CBD6'
    '#39414F' = '#B8C1CD'; '#39445A' = '#B5C0D0'; '#3A4352' = '#B3BCC9'; '#3A4556' = '#B0BAC8'; '#3A4558' = '#AFB9C8'
    '#3F4757' = '#A9B3C1'; '#4A5568' = '#8E99A9'
    # Zaznaczenie i akcent (niebieski)
    '#1A2640' = '#E1EAFD'; '#1B2B40' = '#E1EAFD'; '#1F2B47' = '#DCE7FC'; '#22304D' = '#DDE8FC'; '#233354' = '#D6E4FC'
    '#24304A' = '#E4ECFA'; '#2A3B63' = '#CFDFFB'; '#2C3B5E' = '#C9DAF9'; '#2C4A8F' = '#9DB8F0'; '#2F4478' = '#9DB8F5'
    '#3E6FE0' = '#2F62D9'; '#4C7DF0' = '#3B6FE6'; '#5582EC' = '#4A7BEA'; '#6E86B8' = '#4A64A0'; '#6F8FD8' = '#3F5FB8'
    '#8CB0FF' = '#2F5BD3'; '#8CC0FF' = '#1F5FC4'; '#9FD0FF' = '#1E63B8'; '#C792EA' = '#8A3FC2'
    # Stany: OK, ostrzeżenie, błąd (tło plakietki i kolor tekstu)
    '#15291F' = '#DDF4E9'; '#5EE3AE' = '#0E8A5C'
    '#2E2616' = '#FCEFD7'; '#2E2A16' = '#FAF0D2'; '#FFC46B' = '#A35F00'; '#F5C46B' = '#A35F00'; '#E5B567' = '#93620A'
    '#2E1A1E' = '#FCE4E6'; '#21181C' = '#FCEDEF'; '#3A1E24' = '#FAD9DD'; '#3A1F26' = '#F8D6DB'; '#4A2A32' = '#F2C4CB'
    '#FF7A86' = '#C42B3B'; '#FF8A95' = '#C93A48'; '#D9475A' = '#D43A4F'; '#E85C6E' = '#E04C61'
    # Tekst: od najjaśniejszego (tytuły) do najbardziej przygaszonego
    '#FFFFFF' = '#111827'; '#E9EDF3' = '#18202B'; '#E4E8EF' = '#1C2430'; '#D5DAE3' = '#2A3341'; '#D5DBE5' = '#2A3341'
    '#C9D0DC' = '#323C4A'; '#C9D1DE' = '#323C4A'; '#AEB6C4' = '#444E5D'; '#9AA3B2' = '#545E6D'; '#9AA3B5' = '#545E6D'
    '#8A93B2' = '#5A6378'; '#8791A5' = '#5B6577'; '#7B8496' = '#687284'; '#6B7486' = '#737D8E'; '#6B7487' = '#737D8E'
    '#5E6779' = '#7E8797'
    # Przyciemnienie okna pod paletą poleceń
    '#99070A0E' = '#59101827'
}
#endregion

#region Kontrolki i motyw
$script:ColorTheme = 'Dark'
$script:ThemeDoc = $null
$script:Theme = $null
$script:UI = @{}
$script:State = @{ List = @(); Detail = $null; View = 'summary'; Table = $null; Tree = ''; Scan = $null; Search = ''; Compare = $null; CompareWith = $null; Offline = ''; Restart = $false }
$script:LogItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'

function Get-ThemeColor([string]$Color) {
    if ($script:ColorTheme -eq 'Light' -and $script:LightColorMap.ContainsKey($Color.ToUpperInvariant())) { return $script:LightColorMap[$Color.ToUpperInvariant()] }
    return $Color
}

function Convert-ThemeText([string]$Text) {
    if ($script:ColorTheme -ne 'Light') { return $Text }
    return [regex]::Replace($Text, '#[0-9A-Fa-f]{6}\b', [System.Text.RegularExpressions.MatchEvaluator] { param($m) Get-ThemeColor $m.Value })
}

function Get-Brush([string]$Color) {
    $b = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString((Get-ThemeColor $Color)))
    $b.Freeze()
    return $b
}

function New-UiElement([string]$Xaml) {
    # Motyw trafia do zasobów korzenia przed parsowaniem (StaticResource)
    if (-not $script:ThemeDoc) { $script:ThemeDoc = New-Object System.Xml.XmlDocument; $script:ThemeDoc.LoadXml((Convert-ThemeText $script:ThemeXaml)) }
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml((Convert-ThemeText $Xaml))
    $res = $doc.CreateElement($doc.DocumentElement.LocalName + '.Resources', $doc.DocumentElement.NamespaceURI)
    [void]$res.AppendChild($doc.ImportNode($script:ThemeDoc.DocumentElement, $true))
    [void]$doc.DocumentElement.PrependChild($res)
    return [System.Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $doc))
}

function Get-ThemeResource([string]$Key) {
    if (-not $script:Theme) { $script:Theme = [System.Windows.Markup.XamlReader]::Parse((Convert-ThemeText $script:ThemeXaml)) }
    return $script:Theme[$Key]
}

function Get-Glyph([string]$Code) { return [string][char][Convert]::ToInt32($Code, 16) }

function New-TextBlock([string]$Text, [double]$Size = 13, [string]$Color = '') {
    $t = New-Object System.Windows.Controls.TextBlock
    $t.Text = $Text; $t.FontSize = $Size; $t.VerticalAlignment = 'Center'
    if ($Color) { $t.Foreground = Get-Brush $Color }
    return $t
}

function New-IconContent([string]$Text, [string]$Icon, [double]$IconSize = 13) {
    $sp = New-Object System.Windows.Controls.StackPanel
    $sp.Orientation = 'Horizontal'
    $g = New-Object System.Windows.Controls.TextBlock
    $g.Style = Get-ThemeResource 'Glyph'; $g.Text = Get-Glyph $Icon; $g.FontSize = $IconSize
    [void]$sp.Children.Add($g)
    if ($Text) { $g.Margin = '0,0,8,0'; [void]$sp.Children.Add((New-TextBlock $Text)) }
    return $sp
}

function Add-MenuItem($Menu, [string]$Text, [string]$Icon, [scriptblock]$Action, $Tag = $null) {
    $i = New-Object System.Windows.Controls.MenuItem
    $i.Header = $Text; $i.Tag = $Tag
    $g = New-Object System.Windows.Controls.TextBlock
    $g.Style = Get-ThemeResource 'Glyph'; $g.Text = Get-Glyph $Icon
    $i.Icon = $g
    $i.add_Click($Action)
    [void]$Menu.Items.Add($i)
}

function Invoke-Safe([scriptblock]$Action) {
    # Wyjątek w obsłudze zdarzenia WPF zamknąłby program
    try { & $Action }
    catch { Write-UiLog 'ERROR' $_.Exception.Message; Show-Toast $_.Exception.Message 'crit' }
}
#endregion

#region Dziennik, powiadomienia, schowek, ustawienia
function Write-UiLog([string]$Level, [string]$Message) {
    $script:LogItems.Add([pscustomobject]@{ Time = (Get-Date).ToString('HH:mm:ss'); Level = $Level; Message = $Message })
    while ($script:LogItems.Count -gt 500) { $script:LogItems.RemoveAt(0) }
    if ($script:UI.logList) { $script:UI.logList.ScrollIntoView($script:LogItems[$script:LogItems.Count - 1]) }
}

$script:ToastXaml = @'
<Border xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Background="#1E2530" BorderBrush="#2F3846" BorderThickness="1" CornerRadius="9" Padding="14,10" Margin="0,8,0,0" MaxWidth="460" HorizontalAlignment="Right" Cursor="Hand">
  <StackPanel Orientation="Horizontal">
    <TextBlock x:Name="icon" Style="{StaticResource Glyph}" FontSize="15" Margin="0,0,10,0"/>
    <TextBlock x:Name="text" TextWrapping="Wrap" MaxWidth="390" Foreground="#E4E8EF" VerticalAlignment="Center"/>
  </StackPanel>
</Border>
'@

function Show-Toast([string]$Text, [string]$Tone = 'info') {
    $hostPanel = $script:UI.toastHost
    if (-not $hostPanel) { return }
    $def = @{ info = @('E946', '#8CC0FF', 4); ok = @('E73E', '#5EE3AE', 4); warn = @('E7BA', '#FFC46B', 9); crit = @('EA39', '#FF7A86', 12) }[$Tone]
    $t = New-UiElement $script:ToastXaml
    $t.FindName('icon').Text = Get-Glyph $def[0]
    $t.FindName('icon').Foreground = Get-Brush $def[1]
    $t.FindName('text').Text = $Text
    $t.add_MouseLeftButtonUp({ param($s, $e) $script:UI.toastHost.Children.Remove($s) })
    [void]$hostPanel.Children.Add($t)
    while ($hostPanel.Children.Count -gt 4) { $hostPanel.Children.RemoveAt(0) }
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromSeconds($def[2]); $timer.Tag = $t
    $timer.add_Tick({ param($s, $e) $s.Stop(); $script:UI.toastHost.Children.Remove($s.Tag) })
    $timer.Start()
}

function Set-ClipboardText([string]$Text, [string]$What = 'Skopiowano.') {
    if (-not $Text) { return }
    [System.Windows.Clipboard]::SetDataObject($Text, $true)
    Show-Toast $What 'ok'
}

$script:SettingsFile = if ($env:APPDATA) { Join-Path $env:APPDATA 'GpoExplorer\settings.json' } else { '' }
$script:Settings = @{ Theme = 'Dark'; Domain = ''; Server = ''; AdmxPath = ''; Favorites = @(); Width = 1560; Height = 940; Detail = $true }

function Import-UiSettings {
    if (-not $script:SettingsFile -or -not (Test-Path -LiteralPath $script:SettingsFile)) { return }
    try {
        $j = [System.IO.File]::ReadAllText($script:SettingsFile) | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) { if ($script:Settings.ContainsKey($p.Name)) { $script:Settings[$p.Name] = $p.Value } }
    }
    catch { Write-UiLog 'WARN' "Nie wczytano ustawień programu: $($_.Exception.Message)" }
}

function Export-UiSettings {
    if (-not $script:SettingsFile) { return }
    try {
        [void][System.IO.Directory]::CreateDirectory((Split-Path -Parent $script:SettingsFile))
        [System.IO.File]::WriteAllText($script:SettingsFile, ($script:Settings | ConvertTo-Json))
    }
    catch { Write-UiLog 'WARN' "Nie zapisano ustawień programu: $($_.Exception.Message)" }
}
#endregion

#region Praca w tle (jeden wątek roboczy z silnikiem; okno się nie zawiesza)
$global:GpoSync = [hashtable]::Synchronized(@{ Status = ''; Cancel = $false })
$script:Worker = $null
$script:Job = $null
$script:NextJob = $null

function Initialize-Worker {
    $rs = [runspacefactory]::CreateRunspace()
    $rs.ApartmentState = 'MTA'
    $rs.Open()
    $rs.SessionStateProxy.SetVariable('GpoSync', $global:GpoSync)
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript('$ErrorActionPreference = "Stop"' + "`n" + $script:EngineSource.ToString())
    [void]$ps.Invoke()
    if ($ps.HadErrors) { throw $ps.Streams.Error[0].Exception }
    $ps.Dispose()
    $script:Worker = $rs
}

function Start-UiJob {
    # Kolejne zlecenie czeka na koniec bieżącego; liczy się tylko ostatnie (np. szybkie przeklikiwanie listy)
    param([string]$Title, [string]$Code, [hashtable]$Arguments = @{}, [scriptblock]$OnDone, [scriptblock]$OnError = $null)
    $job = @{ Title = $Title; Code = $Code; Arguments = $Arguments; OnDone = $OnDone; OnError = $OnError }
    if ($script:Job) { $script:NextJob = $job; return }
    $global:GpoSync.Cancel = $false
    $global:GpoSync.Status = $Title
    $ps = [powershell]::Create(); $ps.Runspace = $script:Worker
    [void]$ps.AddScript($Code).AddArgument($Arguments)
    $job.Ps = $ps
    $job.Handle = $ps.BeginInvoke()
    $script:Job = $job
    Update-StatusBar
    $script:UI.JobTimer.Start()
}

function Complete-UiJob {
    if (-not $script:Job) { $script:UI.JobTimer.Stop(); return }
    if (-not $script:Job.Handle.IsCompleted) { Update-StatusBar; return }
    $script:UI.JobTimer.Stop()
    $job = $script:Job; $script:Job = $null
    try {
        $out = @($job.Ps.EndInvoke($job.Handle))
        & $job.OnDone $out
    }
    catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        Write-UiLog 'ERROR' "$($job.Title): $($ex.Message)"
        Show-Toast $ex.Message 'crit'
        if ($job.OnError) { & $job.OnError }
    }
    finally { $job.Ps.Dispose() }
    if ($script:NextJob) { $n = $script:NextJob; $script:NextJob = $null; Start-UiJob -Title $n.Title -Code $n.Code -Arguments $n.Arguments -OnDone $n.OnDone -OnError $n.OnError }
    Update-StatusBar
}

function Update-StatusBar {
    $busy = [bool]$script:Job
    $script:UI.txtStatus.Text = if ($busy) { $global:GpoSync.Status } else { 'Gotowe  •  tylko odczyt' }
    $script:UI.statusDot.Background = Get-Brush $(if ($busy) { '#4C7DF0' } else { '#5EE3AE' })
    $script:UI.busyChip.Visibility = if ($busy) { 'Visible' } else { 'Collapsed' }
    $script:UI.btnCancel.Visibility = if ($busy -and $script:Job.Title -like 'Skan*') { 'Visible' } else { 'Collapsed' }
    if ($busy) { $script:UI.busyText.Text = $script:Job.Title }
}
#endregion

#region Okno główne (układ Domain Ops)
$script:MainXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="GPO Explorer" Width="1560" Height="940" MinWidth="1100" MinHeight="680" WindowStartupLocation="CenterScreen"
        Background="#0F1318" Foreground="#E4E8EF" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True" SnapsToDevicePixels="True" TextOptions.TextFormattingMode="Display">
  <Grid Background="#0F1318">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <Border Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,0,0,1" Padding="16,10">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <Border Width="36" Height="36" CornerRadius="10">
            <Border.Background>
              <LinearGradientBrush StartPoint="0,0" EndPoint="1,1"><GradientStop Color="#4C7DF0" Offset="0"/><GradientStop Color="#8A5CF0" Offset="1"/></LinearGradientBrush>
            </Border.Background>
            <TextBlock Style="{StaticResource Glyph}" Text="&#xE8D7;" FontSize="17" Foreground="White" HorizontalAlignment="Center"/>
          </Border>
          <StackPanel Margin="11,0,0,0" VerticalAlignment="Center">
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="GPO Explorer" FontSize="15" FontWeight="SemiBold" Foreground="#FFFFFF"/>
              <TextBlock x:Name="txtVersion" Foreground="#5E6779" FontSize="11" Margin="7,3,0,0"/>
            </StackPanel>
            <TextBlock x:Name="txtDomain" Foreground="#7B8496" FontSize="11.5"/>
          </StackPanel>
        </StackPanel>
        <Border Grid.Column="1" Style="{StaticResource SegmentHost}" Margin="36,0,0,0" VerticalAlignment="Center">
          <StackPanel Orientation="Horizontal">
            <RadioButton x:Name="wsGpo" Style="{StaticResource WorkspaceTab}" GroupName="ws" Content="Wybrany GPO" ToolTip="Ctrl+1"/>
            <RadioButton x:Name="wsDomain" Style="{StaticResource WorkspaceTab}" GroupName="ws" Content="Cała domena" ToolTip="Ctrl+2"/>
          </StackPanel>
        </Border>
        <StackPanel Grid.Column="3" Orientation="Horizontal" VerticalAlignment="Center">
          <Button x:Name="btnPalette" Style="{StaticResource GhostButton}" ToolTip="Szukaj GPO, widoków i poleceń (Ctrl+K)" Padding="10,7" Margin="0,0,6,0">
            <StackPanel Orientation="Horizontal">
              <TextBlock Style="{StaticResource Glyph}" Text="&#xE721;"/>
              <TextBlock Text="Szukaj" FontSize="12.5" Margin="8,0,0,0" VerticalAlignment="Center"/>
              <Border Background="#1E252F" CornerRadius="4" Padding="5,0" Margin="8,0,0,0" VerticalAlignment="Center"><TextBlock Text="Ctrl+K" FontSize="10.5" Foreground="#8791A5"/></Border>
            </StackPanel>
          </Button>
          <Button x:Name="btnTheme" Style="{StaticResource GhostButton}" ToolTip="Motyw ciemny / jasny" Padding="10,7"><TextBlock Style="{StaticResource Glyph}" Text="&#xE793;" FontSize="15"/></Button>
          <Button x:Name="btnSettings" Style="{StaticResource GhostButton}" ToolTip="Połączenie: domena, kontroler, szablony ADMX" Padding="10,7" Margin="4,0,0,0"><TextBlock Style="{StaticResource Glyph}" Text="&#xE713;" FontSize="15"/></Button>
        </StackPanel>
      </Grid>
    </Border>

    <Grid Grid.Row="1">
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="290" MinWidth="220"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="208"/><ColumnDefinition Width="*" MinWidth="400"/>
      </Grid.ColumnDefinitions>
      <Border Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,0,1,0">
        <Grid Margin="12,14,12,10">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
          <Grid Margin="2,0,0,8">
            <StackPanel Orientation="Horizontal">
              <TextBlock Text="Obiekty GPO" FontSize="14" FontWeight="SemiBold" VerticalAlignment="Center"/>
              <Border Style="{StaticResource Chip}" Margin="10,0,0,0"><TextBlock x:Name="gpoCount" Text="0" Foreground="#AEB6C4" FontSize="11.5"/></Border>
            </StackPanel>
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
              <Button x:Name="btnRefresh" Style="{StaticResource GhostButton}" ToolTip="Wczytaj listę z domeny (F5)"/>
              <Button x:Name="btnFolder" Style="{StaticResource GhostButton}" ToolTip="Otwórz kopię zapasową GPMC albo skopiowany folder Policies"/>
            </StackPanel>
          </Grid>
          <TextBox x:Name="gpoFilter" Grid.Row="1" Tag="GUID albo nazwa – Enter szuka" Margin="0,0,0,8" ToolTip="GUID w dowolnym zapisie: z klamrami i bez, fragment, ścieżka SYSVOL, wpis z dziennika zdarzeń"/>
          <ListBox x:Name="gpoList" Grid.Row="2">
            <ListBox.ItemTemplate>
              <DataTemplate>
                <StackPanel>
                  <DockPanel>
                    <TextBlock DockPanel.Dock="Right" Text="{Binding Star}" Foreground="#FFC46B" Margin="6,0,0,0"/>
                    <TextBlock x:Name="nm" Text="{Binding Name}" TextTrimming="CharacterEllipsis" ToolTip="{Binding Name}"/>
                  </DockPanel>
                  <TextBlock Text="{Binding Guid}" Foreground="#7B8496" FontSize="11" FontFamily="Consolas" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                  <TextBlock Text="{Binding Info}" Foreground="#5E6779" FontSize="11" Margin="0,1,0,0" TextTrimming="CharacterEllipsis"/>
                </StackPanel>
                <DataTemplate.Triggers><DataTrigger Binding="{Binding Dim}" Value="True"><Setter TargetName="nm" Property="Foreground" Value="#7B8496"/></DataTrigger></DataTemplate.Triggers>
              </DataTemplate>
            </ListBox.ItemTemplate>
          </ListBox>
          <TextBlock x:Name="gpoHint" Grid.Row="3" Foreground="#5E6779" FontSize="11.5" TextWrapping="Wrap" Margin="2,8,0,0"/>
        </Grid>
      </Border>
      <GridSplitter Grid.Column="1" Width="5" HorizontalAlignment="Stretch" ResizeBehavior="PreviousAndNext"/>
      <Border Grid.Column="2" BorderBrush="#1E242E" BorderThickness="0,0,1,0">
        <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="navHost" Margin="6,4,10,14"/></ScrollViewer>
      </Border>

      <Grid Grid.Column="3">
        <Grid Margin="26,20,26,16">
          <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
          <Grid Margin="0,0,0,16">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <Border Width="44" Height="44" CornerRadius="11" Background="#1A2640" BorderBrush="#2F4478" BorderThickness="1" VerticalAlignment="Top">
              <TextBlock x:Name="hdrIcon" Style="{StaticResource Glyph}" FontSize="20" Foreground="#8CB0FF" HorizontalAlignment="Center"/>
            </Border>
            <StackPanel Grid.Column="1" Margin="14,0,12,0" VerticalAlignment="Center">
              <DockPanel>
                <Border DockPanel.Dock="Right" Style="{StaticResource Chip}" Margin="12,2,0,0" HorizontalAlignment="Left"><TextBlock x:Name="hdrChip" FontSize="11" Foreground="#8791A5"/></Border>
                <TextBlock x:Name="hdrTitle" FontSize="20" FontWeight="SemiBold" Foreground="#FFFFFF" TextTrimming="CharacterEllipsis" HorizontalAlignment="Left"/>
              </DockPanel>
              <TextBlock x:Name="hdrDesc" Foreground="#8791A5" TextWrapping="Wrap" Margin="0,4,0,0"/>
            </StackPanel>
            <StackPanel Grid.Column="2" Orientation="Horizontal" VerticalAlignment="Top">
              <Border x:Name="busyChip" Style="{StaticResource Chip}" Background="#1A2640" Padding="12,5" Visibility="Collapsed">
                <StackPanel Orientation="Horizontal"><Border Width="8" Height="8" CornerRadius="4" Background="#4C7DF0" Margin="0,0,8,0"/><TextBlock x:Name="busyText" Foreground="#8CC0FF" FontSize="12"/></StackPanel>
              </Border>
              <Button x:Name="btnCopyGuid" Style="{StaticResource GhostButton}" ToolTip="Kopiuj GUID wybranego GPO"/>
              <Button x:Name="btnReport" Style="{StaticResource PrimaryButton}" Margin="6,0,0,0" ToolTip="Pełny raport wybranego GPO w jednym pliku HTML"/>
            </StackPanel>
          </Grid>
          <Border x:Name="paramsCard" Grid.Row="1" Style="{StaticResource Card}" Margin="0,0,0,12" Visibility="Collapsed">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <TextBlock x:Name="paramLabel" Foreground="#AEB6C4" VerticalAlignment="Center" Margin="0,0,12,0"/>
              <TextBox x:Name="paramText" Grid.Column="1"/>
              <ComboBox x:Name="paramCombo" Grid.Column="1">
                <ComboBox.ItemTemplate><DataTemplate><TextBlock Text="{Binding Name}" TextTrimming="CharacterEllipsis"/></DataTemplate></ComboBox.ItemTemplate>
              </ComboBox>
              <Button x:Name="paramButton" Grid.Column="2" Style="{StaticResource PrimaryButton}" Margin="10,0,0,0"/>
            </Grid>
          </Border>
          <UniformGrid x:Name="statsGrid" Grid.Row="2" Rows="1" Margin="0,0,-10,12" Visibility="Collapsed"/>
          <Grid Grid.Row="3" Margin="2,0,0,8">
            <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
            <TextBlock Text="Wyniki" FontSize="14" FontWeight="SemiBold" VerticalAlignment="Center"/>
            <Border Grid.Column="1" Style="{StaticResource Chip}" Margin="10,0,0,0"><TextBlock x:Name="countText" Text="0" Foreground="#AEB6C4" FontSize="11.5"/></Border>
            <TextBlock x:Name="resultHint" Grid.Column="2" Foreground="#5E6779" FontSize="12" VerticalAlignment="Center" Margin="6,0,12,0" TextTrimming="CharacterEllipsis"/>
            <TextBox x:Name="filterBox" Grid.Column="3" Width="260" Tag="Filtruj wyniki (Ctrl+F)…" Margin="0,0,8,0" ToolTip="Wszystkie słowa muszą pasować; słowo z minusem wyklucza"/>
            <StackPanel Grid.Column="4" Orientation="Horizontal">
              <Button x:Name="btnDetail" Style="{StaticResource GhostButton}" ToolTip="Panel szczegółów wiersza" Margin="0,0,4,0"/>
              <Button x:Name="btnCopy" Style="{StaticResource GhostButton}" ToolTip="Kopiuj zaznaczone wiersze lub całą tabelę (format Excel)" Margin="0,0,4,0"/>
              <Button x:Name="btnExport" ToolTip="Eksport widocznych wierszy do CSV, HTML albo JSON"/>
            </StackPanel>
          </Grid>
          <Border Grid.Row="4" Style="{StaticResource Card}" Padding="0">
            <Grid>
              <Grid.ColumnDefinitions>
                <ColumnDefinition x:Name="treeCol" Width="0"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*" MinWidth="240"/><ColumnDefinition Width="Auto"/><ColumnDefinition x:Name="detailCol" Width="340"/>
              </Grid.ColumnDefinitions>
              <Border x:Name="treePane" BorderBrush="#242B36" BorderThickness="0,0,1,0"><TreeView x:Name="tree" BorderThickness="0" Margin="4,6,0,6"/></Border>
              <GridSplitter x:Name="treeSplit" Grid.Column="1" Width="5" HorizontalAlignment="Stretch" ResizeBehavior="PreviousAndNext"/>
              <DataGrid x:Name="grid" Grid.Column="2" Style="{StaticResource DarkGrid}" AutoGenerateColumns="False" Margin="1,1,1,6"/>
              <StackPanel x:Name="emptyState" Grid.Column="2" HorizontalAlignment="Center" VerticalAlignment="Center" IsHitTestVisible="False" Margin="20,40,20,20">
                <Border Width="64" Height="64" CornerRadius="32" Background="#1A2029" HorizontalAlignment="Center"><TextBlock x:Name="emptyIcon" Style="{StaticResource Glyph}" FontSize="26" Foreground="#4A5568" HorizontalAlignment="Center"/></Border>
                <TextBlock x:Name="emptyText" FontSize="15" FontWeight="SemiBold" Foreground="#AEB6C4" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" MaxWidth="440" Margin="0,14,0,0"/>
              </StackPanel>
              <GridSplitter x:Name="detailSplit" Grid.Column="3" Width="5" HorizontalAlignment="Stretch" ResizeBehavior="PreviousAndNext"/>
              <Border x:Name="detailPane" Grid.Column="4" BorderBrush="#242B36" BorderThickness="1,0,0,0">
                <Grid>
                  <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
                  <Grid Margin="14,12,8,6">
                    <TextBlock Text="SZCZEGÓŁY WIERSZA" Foreground="#5E6779" FontSize="11" FontWeight="SemiBold" VerticalAlignment="Center"/>
                    <Button x:Name="btnDetailCopy" Style="{StaticResource GhostButton}" HorizontalAlignment="Right" Padding="6,2" MinHeight="24" ToolTip="Kopiuj szczegóły"/>
                  </Grid>
                  <TextBox x:Name="detailText" Grid.Row="1" Style="{StaticResource ReadOnlyText}" FontFamily="Segoe UI" Margin="8,0,4,8"/>
                </Grid>
              </Border>
            </Grid>
          </Border>
        </Grid>
        <StackPanel x:Name="toastHost" HorizontalAlignment="Right" VerticalAlignment="Bottom" Margin="0,0,26,22"/>
      </Grid>
    </Grid>

    <Border x:Name="logPanel" Grid.Row="2" Height="170" Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,1,0,0" Visibility="Collapsed">
      <ListBox x:Name="logList" Margin="8,6" FontSize="12.5" SelectionMode="Extended">
        <ListBox.ItemContainerStyle><Style TargetType="ListBoxItem" BasedOn="{StaticResource ItemCard}"><Setter Property="Padding" Value="8,2"/><Setter Property="Margin" Value="0"/></Style></ListBox.ItemContainerStyle>
        <ListBox.ItemTemplate>
          <DataTemplate>
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="70"/><ColumnDefinition Width="70"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Text="{Binding Time}" Foreground="#5E6779" FontFamily="Consolas"/>
              <TextBlock x:Name="lvl" Grid.Column="1" Text="{Binding Level}" FontSize="10.5" FontWeight="SemiBold" Foreground="#5EE3AE" VerticalAlignment="Center"/>
              <TextBlock Grid.Column="2" Text="{Binding Message}" TextWrapping="Wrap"/>
            </Grid>
            <DataTemplate.Triggers>
              <DataTrigger Binding="{Binding Level}" Value="WARN"><Setter TargetName="lvl" Property="Foreground" Value="#FFC46B"/></DataTrigger>
              <DataTrigger Binding="{Binding Level}" Value="ERROR"><Setter TargetName="lvl" Property="Foreground" Value="#FF7A86"/></DataTrigger>
            </DataTemplate.Triggers>
          </DataTemplate>
        </ListBox.ItemTemplate>
      </ListBox>
    </Border>

    <Border Grid.Row="3" Background="#12171D" BorderBrush="#1E242E" BorderThickness="0,1,0,0" Padding="16,4,10,4">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <Border x:Name="statusDot" Width="8" Height="8" CornerRadius="4" Background="#5EE3AE" VerticalAlignment="Center"/>
        <TextBlock x:Name="txtStatus" Grid.Column="1" Margin="10,0,0,0" Foreground="#AEB6C4" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
        <Button x:Name="btnCancel" Grid.Column="2" Style="{StaticResource DangerButton}" Content="Przerwij" Padding="10,2" MinHeight="26" Visibility="Collapsed"/>
        <Button x:Name="btnLog" Grid.Column="3" Style="{StaticResource GhostButton}" MinHeight="26" Padding="8,2" Margin="8,0,0,0" ToolTip="Dziennik (Ctrl+L)"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@
#endregion

#region Widoki
# Kolumny: nazwa = szerokość (0 - reszta miejsca). Wiersze: hashtable; __flag - kolor, __detail - panel szczegółów, __guid - GPO wiersza.
$script:Views = [ordered]@{
    summary  = @{ Ws = 'gpo'; Group = 'PODGLĄD'; Title = 'Podsumowanie'; Icon = 'E946'; Columns = [ordered]@{ 'Właściwość' = 230; 'Wartość' = 0 } }
    settings = @{ Ws = 'gpo'; Group = 'PODGLĄD'; Title = 'Ustawienia'; Icon = 'E713'; Columns = [ordered]@{ 'Ustawienie' = 0; 'Stan' = 118; 'Wartość' = 0 } }
    issues   = @{ Ws = 'gpo'; Group = 'PODGLĄD'; Title = 'Problemy'; Icon = 'E7BA'; Columns = [ordered]@{ 'Ocena' = 90; 'Problem' = 0; 'Zalecenie' = 0 } }
    links    = @{ Ws = 'gpo'; Group = 'ZAKRES'; Title = 'Linki'; Icon = 'E71B'; Columns = [ordered]@{ 'Lokalizacja' = 200; 'Rodzaj' = 90; 'Kolejność' = 90; 'Włączony' = 90; 'Wymuszony' = 95; 'Blokada dziedziczenia' = 160; 'DN' = 0 } }
    perms    = @{ Ws = 'gpo'; Group = 'ZAKRES'; Title = 'Uprawnienia'; Icon = 'E72E'; Columns = [ordered]@{ 'Tożsamość' = 280; 'Typ' = 90; 'Prawa' = 0; 'Dziedziczone' = 110; 'SID' = 330 } }
    files    = @{ Ws = 'gpo'; Group = 'TECHNICZNE'; Title = 'Pliki SYSVOL'; Icon = 'E8B7'; Columns = [ordered]@{ 'Plik' = 0; 'Rozmiar' = 90; 'Zmieniono' = 140; 'Ustawienia' = 95; 'Odczyt' = 120 } }
    compare  = @{ Ws = 'gpo'; Group = 'TECHNICZNE'; Title = 'Porównaj z innym'; Icon = 'E8AB'; Columns = [ordered]@{ 'Wynik' = 120; 'Część' = 90; 'Ustawienie' = 210; 'Pierwszy' = 0; 'Drugi' = 0 } }
    all      = @{ Ws = 'domain'; Group = 'PRZEGLĄD'; Title = 'Wszystkie GPO'; Icon = 'E8FD'; Columns = [ordered]@{ 'Nazwa' = 0; 'GUID' = 290; 'Stan' = 190; 'Linki' = 65; 'Wersja K' = 80; 'Wersja U' = 80; 'Utworzono' = 135; 'Zmieniono' = 135 } }
    search   = @{ Ws = 'domain'; Group = 'WYSZUKIWANIE'; Title = 'Szukaj w ustawieniach'; Icon = 'E721'; Columns = [ordered]@{ 'GPO' = 240; 'Część' = 95; 'Ustawienie' = 290; 'Stan' = 110; 'Wartość' = 0 } }
    catalog  = @{ Ws = 'domain'; Group = 'WYSZUKIWANIE'; Title = 'Zasady ADMX'; Icon = 'E8F1'; Columns = [ordered]@{ 'Zasada' = 0; 'Część' = 95; 'Stan' = 140; 'Ustawiają GPO' = 0; 'Kategoria' = 0 } }
    audit    = @{ Ws = 'domain'; Group = 'KONTROLA'; Title = 'Kontrola wszystkich'; Icon = 'E9D9'; Columns = [ordered]@{ 'Ocena' = 90; 'GPO' = 240; 'Problem' = 0; 'Zalecenie' = 0 } }
}
$script:ColumnTypes = @{ 'Kolejność' = [int]; 'Rozmiar' = [long]; 'Ustawienia' = [int]; 'Linki' = [int]; 'Wersja K' = [int]; 'Wersja U' = [int]; 'Zmieniono' = [datetime]; 'Utworzono' = [datetime] }

function Get-YesNo($Value) { if ($Value) { 'Tak' } else { 'Nie' } }
function Get-SeverityFlag([string]$Severity) { switch ($Severity) { 'Wysokie' { 'crit' } 'Średnie' { 'warn' } default { '' } } }

function Get-SummaryPairs($G) {
    $wmi = if (-not $G.WmiFilter) { 'brak' } elseif ($G.WmiFilter.Missing) { "(nie istnieje) {$($G.WmiFilter.Id)}" } else { "$($G.WmiFilter.Name)`n$($G.WmiFilter.Query)" }
    $sys = if ($null -eq $G.SysvolComputerVersion) { 'nie odczytano' } else { "$($G.SysvolComputerVersion) / $($G.SysvolUserVersion)" }
    $apply = @($G.Permissions | Where-Object { $_.Apply -and -not $_.Deny } | ForEach-Object { $_.Name }) -join ', '
    $ext = @($G.Extensions | ForEach-Object { "$($_.Scope): $($_.Name)" }) -join "`n"
    $date = { param($d) if ($d) { ([datetime]$d).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' } }
    $r = [ordered]@{ 'Nazwa' = $G.Name; 'GUID' = $(if ($G.Guid) { "{$($G.Guid)}" }); 'Domena' = $G.Domain; 'Źródło danych' = $G.Source; 'Stan' = $G.Status; 'Opis' = $G.Comment; 'Właściciel' = $G.Owner
        'Utworzono' = (& $date $G.Created); 'Zmieniono' = (& $date $G.Changed)
    }
    if ($G.Source -eq 'AD') { $r['Wersja w AD (komputer / użytkownik)'] = "$($G.ComputerVersion) / $($G.UserVersion)" }
    $r['Wersja w SYSVOL (komputer / użytkownik)'] = $sys
    if ($G.Source -eq 'AD') { $r['Stosowany do (filtrowanie zabezpieczeń)'] = $apply; $r['Filtr WMI'] = $wmi; $r['Rozszerzenia klienta'] = $ext; $r['DN'] = $G.Dn }
    $r['Folder'] = $G.Folder
    return $r
}

function Get-ViewRows([string]$Key) {
    $g = $script:State.Detail
    switch ($Key) {
        'all' {
            foreach ($x in $script:State.List) { @{ 'Nazwa' = $x.Name; 'GUID' = $x.Guid; 'Stan' = $x.Status; 'Linki' = $x.Links.Count; 'Wersja K' = $x.ComputerVersion; 'Wersja U' = $x.UserVersion; 'Utworzono' = $x.Created; 'Zmieniono' = $x.Changed; '__guid' = $x.Guid; '__folder' = $x.Folder; '__flag' = $(if (($x.Flags -band 3) -eq 3) { 'muted' } elseif ($x.Source -eq 'AD' -and -not $x.Links.Count) { 'warn' }) } }
        }
        'search' { foreach ($h in @($script:State.Search)) { if ($h) { @{ 'GPO' = $h.Gpo; 'Część' = $h.Setting.Scope; 'Ustawienie' = $h.Setting.Name; 'Stan' = $h.Setting.State; 'Wartość' = $h.Setting.Value; '__guid' = $h.Guid; '__folder' = $h.Folder; '__detail' = "GPO: $($h.Gpo)`n`n" + (Format-SettingDetail $h.Setting) } } } }
        'catalog' {
            foreach ($p in @($script:State.Catalog)) {
                if (-not $p) { continue }
                $by = @($p.Gpos)
                $folders = @($by | ForEach-Object { $_.Folder } | Select-Object -Unique)
                $detail = "$($p.Name)`n`nStan: $($p.State)`nMiejsce: $($p.Scope) / $($p.Category)"
                foreach ($b in $by) { $detail += "`n`n$($b.Gpo) {$($b.Guid)}`n$($b.State)$(if ($b.Value) { "`n$($b.Value)" })" }
                $detail += "`n`nRejestr:`n$($p.Registry)`n`nSzablon: $($p.File)$(if ($p.Explain) { "`n`nWyjaśnienie:`n$($p.Explain)" })"
                @{ 'Zasada' = $p.Name; 'Część' = $p.Scope; 'Stan' = $p.State; 'Ustawiają GPO' = (@($by | ForEach-Object { "$($_.Gpo): $($_.State)" }) -join "`n"); 'Kategoria' = $p.Category
                    '__detail' = $detail; '__folder' = $(if ($folders.Count -eq 1) { $folders[0] }); '__flag' = $(if (-not $by.Count) { 'muted' })
                }
            }
        }
        'audit' { foreach ($h in @($script:State.Scan)) { if ($h) { @{ 'Ocena' = $h.Issue.Severity; 'GPO' = $h.Gpo; 'Problem' = $h.Issue.Problem; 'Zalecenie' = $h.Issue.Hint; '__guid' = $h.Guid; '__folder' = $h.Folder; '__flag' = (Get-SeverityFlag $h.Issue.Severity) } } } }
    }
    if (-not $g) { return }
    switch ($Key) {
        'summary' { $p = Get-SummaryPairs $g; foreach ($k in $p.Keys) { if ($p[$k]) { @{ 'Właściwość' = $k; 'Wartość' = $p[$k] } } } }
        'settings' { foreach ($s in $g.Settings) { @{ 'Ustawienie' = $s.Name; 'Stan' = $s.State; 'Wartość' = $s.Value; '__path' = "$($s.Scope) / $($s.Category)"; '__detail' = (Format-SettingDetail $s); '__flag' = $(if ($s.State -in 'Wyłączone', 'Element wyłączony') { 'muted' }) } } }
        'issues' { foreach ($i in $g.Issues) { @{ 'Ocena' = $i.Severity; 'Problem' = $i.Problem; 'Zalecenie' = $i.Hint; '__flag' = (Get-SeverityFlag $i.Severity) } } }
        'links' { foreach ($l in $g.Links) { @{ 'Lokalizacja' = $l.Location; 'Rodzaj' = $l.Kind; 'Kolejność' = $l.Order; 'Włączony' = (Get-YesNo $l.Enabled); 'Wymuszony' = (Get-YesNo $l.Enforced); 'Blokada dziedziczenia' = (Get-YesNo $l.BlockInheritance); 'DN' = $l.Dn; '__flag' = $(if (-not $l.Enabled) { 'muted' }) } } }
        'perms' { foreach ($p in $g.Permissions) { @{ 'Tożsamość' = $p.Name; 'Typ' = $(if ($p.Deny) { 'Odmowa' } else { 'Zezwolenie' }); 'Prawa' = $p.Rights; 'Dziedziczone' = (Get-YesNo $p.Inherited); 'SID' = $p.Sid; '__flag' = $(if ($p.Deny) { 'warn' }) } } }
        'files' { foreach ($f in $g.Files) { @{ 'Plik' = $f.Path; 'Rozmiar' = $f.Size; 'Zmieniono' = $f.Changed; 'Ustawienia' = $f.Settings; 'Odczyt' = $f.Status; '__flag' = $(if ($f.Status -eq 'Błąd odczytu') { 'crit' } elseif ($f.Status -eq 'Bez analizy') { 'muted' }) } } }
        'compare' { foreach ($c in @($script:State.Compare)) { if ($c) { @{ 'Wynik' = $c.Result; 'Część' = $c.Scope; 'Ustawienie' = $c.Name; 'Pierwszy' = $c.Left; 'Drugi' = $c.Right; '__detail' = "$($c.Scope) / $($c.Category)`n$($c.Name)`n`n$($c.Result)`n`nPierwszy ($($g.Name)):`n$($c.Left)`n`nDrugi ($($script:State.CompareWith)):`n$($c.Right)"; '__flag' = $(if ($c.Result -eq 'Takie samo') { 'muted' } elseif ($c.Result -eq 'Różne wartości') { 'warn' }) } } } }
    }
}

function Format-SettingDetail($S) {
    $t = "$($S.Name)`n`nStan: $($S.State)`nMiejsce: $($S.Scope) / $($S.Category)"
    if ($S.Value) { $t += "`n`nWartość:`n$($S.Value)" }
    if ($S.Raw) { $t += "`n`nZapis źródłowy:`n$($S.Raw)" }
    if ($S.Explain) { $t += "`n`nWyjaśnienie:`n$($S.Explain)" }
    return $t
}

function New-ResultTable([string]$Key) {
    $t = New-Object System.Data.DataTable
    $cols = $script:Views[$Key].Columns
    foreach ($c in $cols.Keys) { [void]$t.Columns.Add($c, $(if ($script:ColumnTypes.ContainsKey($c)) { $script:ColumnTypes[$c] } else { [string] })) }
    foreach ($c in '__flag', '__detail', '__guid', '__folder', '__path', '__search') { [void]$t.Columns.Add($c, [string]) }
    $t.BeginLoadData()
    foreach ($r in @(Get-ViewRows $Key)) {
        $row = $t.NewRow()
        foreach ($k in $r.Keys) {
            $v = $r[$k]
            if ($null -eq $v -or ($v -is [array] -and -not $v.Count)) { continue }
            if ($v -is [datetime]) { $v = $v.ToLocalTime() }
            $row[$k] = $v
        }
        $text = @(foreach ($c in $cols.Keys) { [string]$row[$c] })
        if (-not $r['__detail']) { $row['__detail'] = @(foreach ($c in $cols.Keys) { if ([string]$row[$c]) { "${c}:`n$($row[$c])`n" } }) -join "`n" }
        # Filtr działa też na ścieżce kategorii i zapisie źródłowym, nie tylko na widocznych kolumnach
        $row['__search'] = ($text -join ' ') + ' ' + $r['__path'] + ' ' + $r['__detail']
        $t.Rows.Add($row)
    }
    $t.EndLoadData()
    return , $t
}

function ConvertTo-LikeText([string]$Text) { return ([regex]::Replace($Text, '[\[\]%*]', '[$0]') -replace "'", "''") }

function Update-ResultFilter {
    $t = $script:State.Table
    if (-not $t) { return }
    $parts = @()
    foreach ($w in @($script:UI.filterBox.Text -split '\s+' | Where-Object { $_ })) {
        if ($w.Length -gt 1 -and $w[0] -eq '-') { $parts += "__search NOT LIKE '%$(ConvertTo-LikeText $w.Substring(1))%'" }
        else { $parts += "__search LIKE '%$(ConvertTo-LikeText $w)%'" }
    }
    if ($script:State.View -eq 'settings' -and $script:State.Tree) {
        $parts += "(__path = '$($script:State.Tree -replace "'", "''")' OR __path LIKE '$(ConvertTo-LikeText $script:State.Tree) / %')"
    }
    $t.DefaultView.RowFilter = $parts -join ' AND '
    $shown = $t.DefaultView.Count
    $script:UI.countText.Text = if ($shown -eq $t.Rows.Count) { "$shown" } else { "$shown z $($t.Rows.Count)" }
    $script:UI.emptyState.Visibility = if ($shown) { 'Collapsed' } else { 'Visible' }
    if ($t.Rows.Count -and -not $shown) { $script:UI.emptyText.Text = 'Żaden wiersz nie pasuje do filtra' }
}

function Set-GridColumns([string]$Key) {
    $grid = $script:UI.grid
    $grid.Columns.Clear()
    $cols = $script:Views[$Key].Columns
    foreach ($c in $cols.Keys) {
        $col = New-Object System.Windows.Controls.DataGridTextColumn
        $col.Header = $c
        $bind = New-Object System.Windows.Data.Binding "[$c]"
        if ($script:ColumnTypes[$c] -eq [datetime]) { $bind.StringFormat = 'yyyy-MM-dd HH:mm' }
        $col.Binding = $bind
        $col.SortMemberPath = $c
        # MinWidth: przy braku miejsca tabela się przewija, zamiast ściskać kolumny do zera
        if ($cols[$c]) { $col.Width = New-Object System.Windows.Controls.DataGridLength $cols[$c]; $col.MinWidth = $(if ($cols[$c] -ge 290) { $cols[$c] } else { [Math]::Min($cols[$c], 150) }) }
        else { $col.Width = New-Object System.Windows.Controls.DataGridLength(1, [System.Windows.Controls.DataGridLengthUnitType]::Star); $col.MinWidth = 150 }
        $style = New-Object System.Windows.Style ([System.Windows.Controls.TextBlock])
        $style.Setters.Add((New-Object System.Windows.Setter([System.Windows.Controls.TextBlock]::TextWrappingProperty, [System.Windows.TextWrapping]::Wrap)))
        # Długie wartości (listy adresów, skrypty) zostają w panelu szczegółów, a tabela pozostaje czytelna
        $style.Setters.Add((New-Object System.Windows.Setter([System.Windows.FrameworkElement]::MaxHeightProperty, [double]90)))
        $col.ElementStyle = $style
        $grid.Columns.Add($col)
    }
}

function Show-View([string]$Key) {
    $v = $script:Views[$Key]; $u = $script:UI; $g = $script:State.Detail
    $script:State.View = $Key
    $script:State.Tree = ''
    $u.NavLock = $true
    $wsButton = if ($v.Ws -eq 'gpo') { $u.wsGpo } else { $u.wsDomain }
    if (-not $wsButton.IsChecked -or -not $u.navHost.Children.Count) { $wsButton.IsChecked = $true; Update-Nav $v.Ws }
    foreach ($c in $u.navHost.Children) { if ($c -is [System.Windows.Controls.RadioButton]) { $c.IsChecked = ($c.Tag -eq $Key) } }
    $u.NavLock = $false

    $u.hdrIcon.Text = Get-Glyph $v.Icon
    if ($v.Ws -eq 'gpo') {
        $u.hdrTitle.Text = if ($g) { $g.Name } else { $v.Title }
        $u.hdrDesc.Text = if ($g) { @($(if ($g.Guid) { "{$($g.Guid)}" }), $g.Status | Where-Object { $_ }) -join '   •   ' } else { 'Wpisz GUID po lewej i naciśnij Enter albo wybierz GPO z listy.' }
        $u.hdrChip.Text = $v.Title
    }
    else {
        $u.hdrTitle.Text = $v.Title
        $u.hdrDesc.Text = switch ($Key) { 'all' { 'Dwuklik otwiera GPO. Żółty – bez linków, szary – wyłączony.' } 'catalog' { 'Każda zasada z szablonów, także nieskonfigurowana, z listą GPO, które ją ustawiają. Puste pole pokazuje wszystkie.' } 'search' { 'Szuka w nazwach, wartościach, kluczach rejestru i ścieżkach ustawień we wszystkich GPO z listy.' } 'audit' { 'Kontrola każdego GPO: SYSVOL, linki, uprawnienia, hasła w preferencjach.' } }
        $u.hdrChip.Text = 'Cała domena'
    }
    $onGpo = if ($v.Ws -eq 'gpo' -and $g) { 'Visible' } else { 'Collapsed' }
    $u.btnReport.Visibility = $onGpo; $u.btnCopyGuid.Visibility = $onGpo

    $u.paramsCard.Visibility = if ($Key -in 'compare', 'search', 'catalog', 'audit') { 'Visible' } else { 'Collapsed' }
    $u.paramText.Visibility = if ($Key -in 'search', 'catalog') { 'Visible' } else { 'Collapsed' }
    $u.paramCombo.Visibility = if ($Key -eq 'compare') { 'Visible' } else { 'Collapsed' }
    switch ($Key) {
        'compare' { $u.paramLabel.Text = 'Drugi GPO'; $u.paramButton.Content = 'Porównaj'; $u.paramCombo.ItemsSource = @($script:State.List | Where-Object { -not $g -or $_.Folder -ne $g.Folder }) }
        'search' { $u.paramLabel.Text = 'Szukany tekst'; $u.paramText.Tag = 'np. WindowsUpdate, \\serwer\udział, SeDebugPrivilege, -słowo wyklucza'; $u.paramButton.Content = 'Szukaj' }
        'catalog' { $u.paramLabel.Text = 'Nazwa zasady'; $u.paramText.Tag = 'np. automatyczne aktualizacje, AUOptions, Windows Update'; $u.paramButton.Content = 'Szukaj' }
        'audit' { $u.paramLabel.Text = "Sprawdzane GPO: $($script:State.List.Count)"; $u.paramButton.Content = 'Sprawdź wszystkie' }
    }
    Update-Stats
    $tree = ($Key -eq 'settings' -and $g -and $g.Settings.Count)
    $u.treeCol.Width = New-Object System.Windows.GridLength $(if ($tree) { 240 } else { 0 })
    $u.treePane.Visibility = $u.treeSplit.Visibility = if ($tree) { 'Visible' } else { 'Collapsed' }
    if ($tree) { Update-Tree }

    $u.emptyIcon.Text = Get-Glyph $v.Icon
    $u.emptyText.Text = switch ($Key) {
        'all' { 'Lista GPO jest pusta' } { $_ -in 'search', 'catalog' } { 'Wpisz tekst i naciśnij «Szukaj»' } 'audit' { 'Naciśnij «Sprawdź wszystkie»' }
        default { if (-not $g) { 'Nie wybrano GPO' } elseif ($Key -eq 'compare') { 'Wybierz drugi GPO i naciśnij «Porównaj»' } elseif ($Key -eq 'issues') { 'Nie wykryto problemów' } elseif ($g.Source -ne 'AD' -and $Key -in 'links', 'perms') { 'Tych danych nie ma w plikach – są tylko w Active Directory' } else { 'Brak danych' } }
    }
    $u.FilterLock = $true; $u.filterBox.Text = ''; $u.FilterLock = $false
    $u.grid.ItemsSource = $null
    Set-GridColumns $Key
    $script:State.Table = New-ResultTable $Key
    $u.grid.ItemsSource = $script:State.Table.DefaultView
    $u.detailText.Text = ''
    $u.resultHint.Text = ''
    Update-ResultFilter
}

function Update-Nav([string]$Ws) {
    $h = $script:UI.navHost
    $h.Children.Clear()
    $group = ''
    foreach ($k in $script:Views.Keys) {
        $v = $script:Views[$k]
        if ($v.Ws -ne $Ws) { continue }
        if ($v.Group -ne $group) {
            $group = $v.Group
            $t = New-Object System.Windows.Controls.TextBlock
            $t.Style = Get-ThemeResource 'NavHeader'; $t.Text = $group
            [void]$h.Children.Add($t)
        }
        $r = New-Object System.Windows.Controls.RadioButton
        $r.Style = Get-ThemeResource 'NavItem'
        $r.GroupName = 'nav'; $r.Tag = $k
        $r.Content = New-IconContent $v.Title $v.Icon 14
        $r.add_Checked({ param($s, $e) if (-not $script:UI.NavLock) { $script:UI.NavKey = $s.Tag; Invoke-Safe { Show-View $script:UI.NavKey } } })
        [void]$h.Children.Add($r)
    }
}

function Update-Stats {
    $h = $script:UI.statsGrid; $g = $script:State.Detail
    $h.Children.Clear()
    $show = ($script:State.View -eq 'summary' -and $g)
    $h.Visibility = if ($show) { 'Visible' } else { 'Collapsed' }
    if (-not $show) { return }
    $worst = @($g.Issues | Where-Object { $_.Severity -eq 'Wysokie' }).Count
    $tiles = @(
        @('Ustawienia komputera', @($g.Settings | Where-Object { $_.Scope -eq 'Komputer' }).Count, '#8CC0FF', 'settings'),
        @('Ustawienia użytkownika', @($g.Settings | Where-Object { $_.Scope -eq 'Użytkownik' }).Count, '#8CC0FF', 'settings'),
        @('Aktywne linki', $(if ($g.Source -eq 'AD') { @($g.Links | Where-Object { $_.Enabled }).Count } else { '–' }), '#5EE3AE', 'links'),
        @('Problemy', $g.Issues.Count, $(if ($worst) { '#FF7A86' } elseif ($g.Issues.Count) { '#FFC46B' } else { '#5EE3AE' }), 'issues'))
    foreach ($t in $tiles) {
        $b = New-Object System.Windows.Controls.Border
        $b.Style = Get-ThemeResource 'Card'; $b.Margin = '0,0,10,0'; $b.Cursor = [System.Windows.Input.Cursors]::Hand; $b.Tag = $t[3]
        $sp = New-Object System.Windows.Controls.StackPanel
        [void]$sp.Children.Add((New-TextBlock $t[0] 12 '#8791A5'))
        $n = New-TextBlock ([string]$t[1]) 24 $t[2]; $n.FontWeight = 'SemiBold'; $n.HorizontalAlignment = 'Left'
        [void]$sp.Children.Add($n)
        $b.Child = $sp
        $b.add_MouseLeftButtonUp({ param($s, $e) $script:UI.NavKey = $s.Tag; Invoke-Safe { Show-View $script:UI.NavKey } })
        [void]$h.Children.Add($b)
    }
}

function Update-Tree {
    # Drzewo kategorii jak w edytorze zasad: część / kategoria / podkategoria, z liczbą ustawień
    $tree = $script:UI.tree
    $script:UI.TreeLock = $true
    $tree.Items.Clear()
    $counts = @{}; $nodes = @{}
    foreach ($s in $script:State.Detail.Settings) {
        $path = ''
        foreach ($p in ("$($s.Scope) / $($s.Category)" -split ' / ')) { $path = if ($path) { "$path / $p" } else { $p }; $counts[$path] = 1 + $counts[$path] }
    }
    foreach ($path in @(@($counts.Keys) | Sort-Object)) {
        $cut = $path.LastIndexOf(' / ')
        $item = New-Object System.Windows.Controls.TreeViewItem
        $item.Tag = $path
        $item.Header = '{0}  ({1})' -f $(if ($cut -ge 0) { $path.Substring($cut + 3) } else { $path }), $counts[$path]
        $item.IsExpanded = (@($path -split ' / ').Count -le 2)
        $nodes[$path] = $item
        $parent = if ($cut -ge 0) { $nodes[$path.Substring(0, $cut)] } else { $tree }
        [void]$parent.Items.Add($item)
    }
    $script:UI.TreeLock = $false
}
#endregion

#region Lista GPO i polecenia
function Update-GpoList {
    $text = $script:UI.gpoFilter.Text.Trim()
    $list = $script:State.List
    if ($text) { $list = @(Find-Gpo -Identity $text -List $list) }
    $fav = @($script:Settings.Favorites)
    $items = @(foreach ($g in $list) {
            $isFav = $fav -contains $g.Guid
            $info = if ($g.Source -eq 'AD') { '{0}, linki: {1}' -f $g.Status, $g.Links.Count } else { $g.Source }
            [pscustomobject]@{ Name = $g.Name; Guid = $g.Guid; Info = $info; Star = $(if ($isFav) { [string][char]0x2605 } else { '' }); Dim = (($g.Flags -band 3) -eq 3); Gpo = $g; Rank = $(if ($isFav) { 0 } else { 1 }) }
        })
    $script:UI.ListLock = $true
    $script:UI.gpoList.ItemsSource = @($items | Sort-Object Rank, Name)
    $script:UI.ListLock = $false
    $script:UI.gpoCount.Text = if ($items.Count -eq $script:State.List.Count) { "$($items.Count)" } else { "$($items.Count) z $($script:State.List.Count)" }
    $script:UI.gpoHint.Text = if ($text -and -not $items.Count) { 'Brak na liście. Enter sprawdzi, czym jest ten GUID.' } else { '' }
}

function Import-GpoListUi {
    # Lista z domeny
    $script:State.Offline = ''; $script:State.Catalog = $null; $script:State.Scan = $null; $script:State.Search = $null
    Start-UiJob -Title 'Wczytywanie listy GPO' -Arguments @{ Domain = $script:Settings.Domain; Server = $script:Settings.Server; Admx = $script:Settings.AdmxPath } -Code @'
param($a)
$script:AdmxPath = $a.Admx; $script:AdmxLanguage = ''; $script:Admx = $null; $global:Details = @{}
$c = Connect-GpoDomain -Domain $a.Domain -Server $a.Server
[pscustomobject]@{ Dns = $c.Dns; Dc = $c.Dc; List = @(Get-GpoList) }
'@ -OnDone {
        param($o)
        $script:State.List = @($o[0].List | Sort-Object Name)
        $script:UI.txtDomain.Text = "$($o[0].Dns)  •  $($o[0].Dc)"
        Write-UiLog 'OK' "Wczytano $($script:State.List.Count) GPO z $($o[0].Dc)."
        Complete-ListLoad
    } -OnError { $script:UI.txtDomain.Text = 'brak połączenia z domeną'; $script:UI.gpoHint.Text = 'Bez domeny możesz otworzyć kopię zapasową GPMC – ikona folderu powyżej.' }
}

function Open-OfflineUi([string]$Path) {
    $script:State.Catalog = $null; $script:State.Scan = $null; $script:State.Search = $null
    Start-UiJob -Title 'Odczyt folderu' -Arguments @{ Path = $Path; Admx = $script:Settings.AdmxPath } -Code @'
param($a)
$script:AdmxPath = $a.Admx; $script:AdmxLanguage = ''; $global:Details = @{}
[pscustomobject]@{ Path = $a.Path; List = @(Get-OfflineGpoList $a.Path) }
'@ -OnDone {
        param($o)
        if (-not @($o[0].List).Count) { Show-Toast 'W tym folderze nie ma kopii GPMC ani folderów GPO.' 'warn'; return }
        $script:State.Offline = $o[0].Path
        $script:State.List = @($o[0].List | Sort-Object Name)
        $script:UI.txtDomain.Text = "folder: $($o[0].Path)"
        Write-UiLog 'OK' "Wczytano $($script:State.List.Count) GPO z folderu $($o[0].Path)."
        Complete-ListLoad
    }
}

function Complete-ListLoad {
    $script:State.Detail = $null; $script:State.Compare = $null
    Update-GpoList
    Show-View $script:State.View
    if ($script:UI.gpoFilter.Text) { Search-GpoUi }
    elseif ($script:State.List.Count -eq 1) { Open-GpoUi $script:State.List[0] }
}

# Odczyt z pamięcią podręczną wątku roboczego: skan domeny i otwieranie GPO nie czytają tego samego dwa razy
$script:DetailCode = @'
function Get-CachedDetail($Guid, $Folder, $Offline) {
    if (-not $global:Details.ContainsKey($Folder)) { $global:Details[$Folder] = if ($Offline) { Get-OfflineGpoDetail $Folder } else { Get-GpoDetail $Guid } }
    $global:Details[$Folder]
}
'@

function Open-GpoUi($Gpo) {
    Start-UiJob -Title 'Odczyt GPO' -Arguments @{ Gpo = $Gpo; Offline = [bool]($Gpo.Source -ne 'AD') } -Code ("param(`$a)`n" + $script:DetailCode + @'

if ($a.Offline) { Get-OfflineGpoDetail $a.Gpo.Folder $a.Gpo } else { [void]$global:Details.Remove($a.Gpo.Folder); Get-CachedDetail $a.Gpo.Guid $a.Gpo.Folder $false }
'@) -OnDone {
        param($o)
        $script:State.Detail = $o[0]; $script:State.Compare = $null
        Write-UiLog 'OK' "Odczytano «$($o[0].Name)»: ustawienia $($o[0].Settings.Count), problemy $($o[0].Issues.Count)."
        $key = if ($script:Views[$script:State.View].Ws -eq 'gpo') { $script:State.View } else { 'summary' }
        Show-View $key
    }
}

function Search-GpoUi {
    $text = $script:UI.gpoFilter.Text.Trim()
    if (-not $text) { return }
    $hit = @(Find-Gpo -Identity $text -List $script:State.List)
    if ($hit.Count -eq 1) { Open-GpoUi $hit[0]; return }
    if ($hit.Count) { Show-Toast "Pasujących GPO: $($hit.Count). Wybierz z listy." 'info'; return }
    Start-UiJob -Title 'Sprawdzanie GUID' -Arguments @{ Text = $text } -Code 'param($a) [pscustomobject](Get-UnknownGuidInfo $a.Text)' -OnDone {
        param($o)
        Write-UiLog 'WARN' $o[0].Text
        Show-Toast $o[0].Text 'warn'
        $script:UI.gpoHint.Text = $o[0].Text
        if ($o[0].Folder) { $g = New-GpoRecord; $g.Source = 'Osierocony folder SYSVOL'; $g.Folder = $o[0].Folder; $g.Guid = Get-GuidFromText $o[0].Folder; $g.Name = '(brak w AD)'; $g.Status = 'Usunięty z AD'; Open-GpoUi $g }
    }
}

function Open-RowGpo {
    # Dwuklik w widokach domeny
    $row = $script:UI.grid.SelectedItem
    if (-not $row) { return }
    if (-not [string]$row['__folder']) {
        if ($script:State.View -eq 'catalog') { Show-Toast $(if ([string]$row['Ustawiają GPO']) { 'Tę zasadę ustawia kilka GPO – ich nazwy są w szczegółach wiersza.' } else { 'Żaden odczytany GPO nie ustawia tej zasady.' }) 'info' }
        return
    }
    $folder = [string]$row['__folder']
    $g = @($script:State.List | Where-Object { $_.Folder -eq $folder })
    if (-not $g.Count) { return }
    if ($script:State.View -in 'search', 'catalog') { $script:State.View = 'settings' } elseif ($script:State.View -eq 'audit') { $script:State.View = 'issues' }
    Open-GpoUi $g[0]
}

function Start-DomainScan([string]$Mode, [string]$Text = '') {
    if (-not $script:State.List.Count -and $Mode -ne 'catalog') { Show-Toast 'Najpierw wczytaj listę GPO.' 'warn'; return }
    $list = @($script:State.List | ForEach-Object { @{ Name = $_.Name; Guid = $_.Guid; Folder = $_.Folder } })
    Start-UiJob -Title 'Skan wszystkich GPO' -Arguments @{ List = $list; Mode = $Mode; Text = $Text; Offline = [bool]$script:State.Offline; Admx = $script:Settings.AdmxPath } -Code ("param(`$a)`n" + $script:DetailCode + @'

if ($a.Mode -eq 'catalog') {
    Import-AdmxIndex -Path $a.Admx
    if (-not $script:Admx.Policies.Count) { throw 'Nie znaleziono szablonów ADMX. Wskaż ich folder w ustawieniach połączenia (ikona koła zębatego).' }
}
$n = 0; $gpoRead = New-Object System.Collections.ArrayList; $rows = New-Object System.Collections.ArrayList; $failed = New-Object System.Collections.ArrayList
foreach ($g in $a.List) {
    if ($GpoSync.Cancel) { break }
    $n++
    try {
        $d = Get-CachedDetail $g.Guid $g.Folder $a.Offline
        if ($a.Mode -eq 'catalog') { [void]$gpoRead.Add($d) }
        elseif ($a.Mode -eq 'search') { foreach ($s in $d.Settings) { if (Test-TextMatch (Get-SettingSearchText $s) $a.Text) { [void]$rows.Add([pscustomobject]@{ Gpo = $d.Name; Guid = $g.Guid; Folder = $g.Folder; Setting = $s }) } } }
        else { foreach ($i in $d.Issues) { [void]$rows.Add([pscustomobject]@{ Gpo = $d.Name; Guid = $g.Guid; Folder = $g.Folder; Issue = $i }) } }
    }
    catch { [void]$failed.Add("$($g.Name): $($_.Exception.Message)") }
    Set-EngineStatus "Skan GPO $n z $($a.List.Count): $($g.Name)"
}
if ($a.Mode -eq 'catalog') {
    # GPO z nieczytelnym plikiem też oznacza niepewny wynik: brak zasady na liście nie dowodzi, że jej nie ma
    $bad = @($gpoRead | Where-Object { @($_.Files | Where-Object { $_.Status -eq 'Błąd odczytu' }).Count -or @($_.Issues | Where-Object { $_.Problem -like '*SYSVOL jest niedostępny*' -or $_.Problem -like 'Brak folderu GPO*' }).Count })
    foreach ($d in $bad) { [void]$failed.Add("$($d.Name): nie wszystkie pliki udało się odczytać") }
    $all = $a.List.Count -and $n -eq $a.List.Count -and -not $failed.Count
    foreach ($p in @(Find-AdmxPolicy -Text $a.Text -Details $gpoRead -Complete $all | Sort-Object Name, Scope)) { [void]$rows.Add($p) }
}
[pscustomobject]@{ Mode = $a.Mode; Text = $a.Text; Rows = $rows.ToArray(); Failed = $failed.ToArray(); Done = $n; Total = $a.List.Count }
'@) -OnDone {
        param($o)
        $r = $o[0]
        $rank = @{ 'Wysokie' = 0; 'Średnie' = 1; 'Niskie' = 2 }
        if ($r.Mode -eq 'search') { $script:State.Search = @($r.Rows); Show-View 'search'; $script:UI.paramText.Text = $r.Text }
        elseif ($r.Mode -eq 'catalog') { $script:State.Catalog = @($r.Rows); Show-View 'catalog'; $script:UI.paramText.Text = $r.Text }
        else { $script:State.Scan = @($r.Rows | Sort-Object { $rank[$_.Issue.Severity] }, Gpo); Show-View 'audit' }
        if (-not @($r.Rows).Count) { $script:UI.emptyText.Text = if ($r.Mode -eq 'search') { 'Żadne ustawienie nie pasuje' } elseif ($r.Mode -eq 'catalog') { 'Żadna zasada nie pasuje' } else { 'Nie wykryto problemów' } }
        foreach ($f in $r.Failed) { Write-UiLog 'ERROR' $f }
        $note = if ($r.Done -lt $r.Total) { "Przerwano po $($r.Done) z $($r.Total) GPO – wynik niepełny" } elseif (@($r.Failed).Count) { "GPO z błędami odczytu: $(@($r.Failed).Count) (szczegóły w dzienniku)" } else { "Sprawdzono GPO: $($r.Done)" }
        $script:UI.resultHint.Text = $note
        Write-UiLog $(if ($r.Done -lt $r.Total -or @($r.Failed).Count) { 'WARN' } else { 'OK' }) "$note. Wyniki: $(@($r.Rows).Count)."
    }
}

function Start-CompareUi {
    $other = $script:UI.paramCombo.SelectedItem
    if (-not $script:State.Detail -or -not $other) { Show-Toast 'Wybierz drugi GPO.' 'warn'; return }
    Start-UiJob -Title 'Porównywanie GPO' -Arguments @{ Left = $script:State.Detail; Other = $other; Offline = [bool]($other.Source -ne 'AD') } -Code ("param(`$a)`n" + $script:DetailCode + @'

$right = Get-CachedDetail $a.Other.Guid $a.Other.Folder $a.Offline
[pscustomobject]@{ Name = $right.Name; Folder = $right.Folder; Rows = @(Compare-GpoSettings $a.Left $right) }
'@) -OnDone {
        param($o)
        $rows = @($o[0].Rows); $script:State.CompareWith = $o[0].Name
        $rank = @{ 'Różne wartości' = 0; 'Tylko w pierwszym' = 1; 'Tylko w drugim' = 2; 'Takie samo' = 3 }
        $script:State.Compare = @($rows | Sort-Object { $rank[$_.Result] }, Scope, Category, Name)
        Show-View 'compare'
        $folder = $o[0].Folder
        $script:UI.paramCombo.SelectedItem = @($script:State.List | Where-Object { $_.Folder -eq $folder })[0]
        $same = @($rows | Where-Object { $_.Result -eq 'Takie samo' }).Count
        $script:UI.resultHint.Text = "Różnice: $($rows.Count - $same), takie same: $same"
        if (-not $rows.Count) { $script:UI.emptyText.Text = 'Oba GPO są bez ustawień' }
    }
}

function Switch-Favorite($Gpo) {
    if (-not $Gpo.Guid) { return }
    $fav = @($script:Settings.Favorites)
    $script:Settings.Favorites = if ($fav -contains $Gpo.Guid) { @($fav | Where-Object { $_ -ne $Gpo.Guid }) } else { @($fav) + $Gpo.Guid }
    Update-GpoList
}

function Get-VisibleRows([switch]$Selected) {
    # Widoczne wiersze w kolejności tabeli jako obiekty (bez kolumn technicznych)
    $src = @($script:UI.grid.Items)
    if ($Selected -and $script:UI.grid.SelectedItems.Count) { $sel = $script:UI.grid.SelectedItems; $src = @($src | Where-Object { $sel.Contains($_) }) }
    foreach ($r in $src) {
        $o = [ordered]@{}
        foreach ($c in $script:Views[$script:State.View].Columns.Keys) { $v = $r[$c]; $o[$c] = if ($v -is [DBNull]) { '' } elseif ($v -is [datetime]) { $v.ToString('yyyy-MM-dd HH:mm') } else { $v } }
        if ($script:State.View -eq 'settings') { $o['Ścieżka'] = [string]$r['__path'] }
        [pscustomobject]$o
    }
}

function Copy-ResultRows {
    $rows = @(Get-VisibleRows -Selected)
    if (-not $rows.Count) { return }
    $names = @($rows[0].PSObject.Properties.Name)
    $lines = @($names -join "`t") + @(foreach ($r in $rows) { @(foreach ($n in $names) { ([string]$r.$n) -replace '\s*\r?\n\s*', '; ' -replace "`t", ' ' }) -join "`t" })
    Set-ClipboardText ($lines -join "`r`n") "Skopiowano wiersze: $($rows.Count)"
}

function Get-SafeFileName([string]$Name) { return ($Name -replace '[\\/:*?"<>|]', '_') }

function Export-ResultRows {
    $rows = @(Get-VisibleRows)
    if (-not $rows.Count) { Show-Toast 'Brak wierszy do eksportu.' 'warn'; return }
    $title = $script:Views[$script:State.View].Title
    if ($script:Views[$script:State.View].Ws -eq 'gpo') { $title = "$($script:State.Detail.Name) – $title" }
    $d = New-Object Microsoft.Win32.SaveFileDialog
    $d.Filter = 'CSV (Excel)|*.csv|Raport HTML|*.html|JSON|*.json'
    $d.FileName = Get-SafeFileName "$title $(Get-Date -Format 'yyyy-MM-dd')"
    if (-not $d.ShowDialog($script:UI.Window)) { return }
    Save-Rows -Rows $rows -Path $d.FileName -Title $title
    Write-UiLog 'OK' "Zapisano $($rows.Count) wierszy: $($d.FileName)"
    Show-Toast "Zapisano: $($d.FileName)" 'ok'
}

function Export-ReportUi {
    $g = $script:State.Detail
    if (-not $g) { return }
    $d = New-Object Microsoft.Win32.SaveFileDialog
    $d.Filter = 'Raport HTML|*.html|JSON|*.json'
    $d.FileName = Get-SafeFileName "GPO $($g.Name) $(Get-Date -Format 'yyyy-MM-dd')"
    if (-not $d.ShowDialog($script:UI.Window)) { return }
    if ($d.FileName -like '*.json') { Save-GpoJson $g $d.FileName } else { Save-GpoHtml $g $d.FileName }
    Write-UiLog 'OK' "Zapisano raport: $($d.FileName)"
    Show-Toast "Zapisano: $($d.FileName)" 'ok'
}
#endregion

#region Okna pomocnicze
$script:PaletteXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Szukaj" Width="700" SizeToContent="Height" WindowStyle="None" ResizeMode="NoResize" ShowInTaskbar="False" WindowStartupLocation="CenterOwner"
        Background="#161B22" Foreground="#E4E8EF" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <Border BorderBrush="#3A4558" BorderThickness="1" Padding="12">
    <StackPanel>
      <TextBox x:Name="q" FontSize="15" MinHeight="36" Tag="GUID, nazwa GPO, widok albo polecenie"/>
      <ListBox x:Name="l" Height="400" Margin="0,10,0,6"/>
      <TextBlock Foreground="#6B7486" FontSize="11.5" Text="↑ ↓ wybór  •  Enter otwórz  •  Esc zamknij"/>
    </StackPanel>
  </Border>
</Window>
'@

function Update-Palette {
    $w = $script:UI.Palette; $list = $w.FindName('l'); $q = $w.FindName('q').Text.Trim()
    $items = @(
        foreach ($k in $script:Views.Keys) { @{ Text = $script:Views[$k].Title; Sub = 'widok'; Icon = $script:Views[$k].Icon; Kind = 'view'; Value = $k } }
        @{ Text = 'Wczytaj listę GPO z domeny'; Sub = 'polecenie'; Icon = 'E72C'; Kind = 'cmd'; Value = { Import-GpoListUi } }
        @{ Text = 'Otwórz kopię zapasową GPMC lub folder'; Sub = 'polecenie'; Icon = 'E8DA'; Kind = 'cmd'; Value = { Select-OfflineFolder } }
        @{ Text = 'Raport HTML wybranego GPO'; Sub = 'polecenie'; Icon = 'EDE1'; Kind = 'cmd'; Value = { Export-ReportUi } }
        @{ Text = 'Zmień motyw: ciemny / jasny'; Sub = 'polecenie'; Icon = 'E793'; Kind = 'cmd'; Value = { Switch-Theme } }
        @{ Text = 'Połączenie i szablony ADMX'; Sub = 'polecenie'; Icon = 'E713'; Kind = 'cmd'; Value = { Show-ConnectionDialog } }
    )
    if ($q) {
        $items = @($items | Where-Object { Test-TextMatch $_.Text $q })
        $items += @(Find-Gpo -Identity $q -List $script:State.List | Select-Object -First 30 | ForEach-Object { @{ Text = $_.Name; Sub = $_.Guid; Icon = 'E8D7'; Kind = 'gpo'; Value = $_ } })
        if (-not $items.Count -and (Get-GuidFromText $q)) { $items = @(@{ Text = 'Sprawdź, czym jest ten GUID'; Sub = Get-GuidFromText $q; Icon = 'E721'; Kind = 'guid'; Value = $q }) }
    }
    $list.Items.Clear()
    foreach ($i in $items) {
        $li = New-Object System.Windows.Controls.ListBoxItem
        $li.Tag = $i
        $sp = New-IconContent $i.Text $i.Icon 14
        $t = New-TextBlock $i.Sub 11.5 '#7B8496'; $t.Margin = '12,0,0,0'
        [void]$sp.Children.Add($t)
        $li.Content = $sp
        $li.add_MouseLeftButtonUp({ Complete-Palette })
        [void]$list.Items.Add($li)
    }
    if ($list.Items.Count) { $list.SelectedIndex = 0 }
}

function Complete-Palette {
    $sel = $script:UI.Palette.FindName('l').SelectedItem
    if ($sel) { $script:UI.PaletteChoice = $sel.Tag; $script:UI.Palette.DialogResult = $true }
}

function Show-Palette {
    $w = New-UiElement $script:PaletteXaml
    $w.Owner = $script:UI.Window
    $script:UI.Palette = $w; $script:UI.PaletteChoice = $null
    $w.FindName('q').add_TextChanged({ Invoke-Safe { Update-Palette } })
    $w.add_PreviewKeyDown({
            param($s, $e)
            $l = $s.FindName('l')
            switch ([string]$e.Key) {
                'Escape' { $s.Close(); $e.Handled = $true }
                'Return' { Complete-Palette; $e.Handled = $true }
                'Down' { if ($l.SelectedIndex -lt $l.Items.Count - 1) { $l.SelectedIndex++; $l.ScrollIntoView($l.SelectedItem) }; $e.Handled = $true }
                'Up' { if ($l.SelectedIndex -gt 0) { $l.SelectedIndex--; $l.ScrollIntoView($l.SelectedItem) }; $e.Handled = $true }
            }
        })
    Update-Palette
    [void]$w.FindName('q').Focus()
    [void]$w.ShowDialog()
    $c = $script:UI.PaletteChoice
    if (-not $c) { return }
    switch ($c.Kind) {
        'view' { Show-View $c.Value }
        'cmd' { & $c.Value }
        'gpo' { Open-GpoUi $c.Value }
        'guid' { $script:UI.gpoFilter.Text = $c.Value; Search-GpoUi }
    }
}

$script:ConnectionXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Połączenie" Width="520" SizeToContent="Height" ResizeMode="NoResize" ShowInTaskbar="False" WindowStartupLocation="CenterOwner"
        Background="#0F1318" Foreground="#E4E8EF" FontFamily="Segoe UI" FontSize="13" UseLayoutRounding="True">
  <StackPanel Margin="22,18">
    <TextBlock Text="Domena" Foreground="#AEB6C4" Margin="0,0,0,5"/>
    <TextBox x:Name="domain" Tag="puste – domena tego komputera"/>
    <TextBlock Text="Kontroler domeny" Foreground="#AEB6C4" Margin="0,12,0,5"/>
    <TextBox x:Name="server" Tag="puste – wybrany automatycznie"/>
    <TextBlock Text="Folder szablonów ADMX" Foreground="#AEB6C4" Margin="0,12,0,5"/>
    <TextBox x:Name="admx" Tag="puste – magazyn centralny, potem ten komputer"/>
    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,20,0,0">
      <Button x:Name="cancel" Content="Anuluj" IsCancel="True" Margin="0,0,8,0"/>
      <Button x:Name="ok" Content="Połącz" IsDefault="True" Style="{StaticResource PrimaryButton}"/>
    </StackPanel>
  </StackPanel>
</Window>
'@

function Show-ConnectionDialog {
    $w = New-UiElement $script:ConnectionXaml
    $w.Owner = $script:UI.Window
    $w.FindName('domain').Text = $script:Settings.Domain; $w.FindName('server').Text = $script:Settings.Server; $w.FindName('admx').Text = $script:Settings.AdmxPath
    $w.FindName('ok').add_Click({ param($s, $e) [System.Windows.Window]::GetWindow($s).DialogResult = $true })
    if (-not $w.ShowDialog()) { return }
    $script:Settings.Domain = $w.FindName('domain').Text.Trim(); $script:Settings.Server = $w.FindName('server').Text.Trim(); $script:Settings.AdmxPath = $w.FindName('admx').Text.Trim()
    Export-UiSettings
    Import-GpoListUi
}

function Select-OfflineFolder {
    Add-Type -AssemblyName System.Windows.Forms
    $d = New-Object System.Windows.Forms.FolderBrowserDialog
    $d.Description = 'Kopia zapasowa GPMC, folder jednego GPO albo folder z wieloma GPO'
    try { if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Open-OfflineUi $d.SelectedPath } } finally { $d.Dispose() }
}

function Switch-Theme {
    # Kolory są wpisane w XAML przy tworzeniu okna, więc okno powstaje od nowa z zachowanymi danymi
    if ($script:Job) { Show-Toast 'Poczekaj na koniec bieżącej operacji.' 'warn'; return }
    $script:Settings.Theme = if ($script:Settings.Theme -eq 'Light') { 'Dark' } else { 'Light' }
    $script:State.Restart = $true
    $script:UI.Window.Close()
}

function Set-LogVisible([bool]$Visible) { $script:UI.logPanel.Visibility = if ($Visible) { 'Visible' } else { 'Collapsed' } }

function Update-DetailPane {
    $on = [bool]$script:Settings.Detail
    $script:UI.detailCol.Width = New-Object System.Windows.GridLength $(if ($on) { 300 } else { 0 })
    $script:UI.detailPane.Visibility = $script:UI.detailSplit.Visibility = if ($on) { 'Visible' } else { 'Collapsed' }
}
#endregion

#region Budowa okna
function New-MainWindow {
    $script:ColorTheme = $script:Settings.Theme
    $script:ThemeDoc = $null; $script:Theme = $null
    $w = New-UiElement $script:MainXaml
    $script:UI = @{ Window = $w }
    $u = $script:UI
    foreach ($m in [regex]::Matches($script:MainXaml, 'x:Name="(\w+)"')) { $n = $m.Groups[1].Value; $o = $w.FindName($n); if ($o) { $u[$n] = $o } }
    $u.txtVersion.Text = "v$script:AppVersion"
    $w.Width = [Math]::Min([double]$script:Settings.Width, [System.Windows.SystemParameters]::WorkArea.Width)
    $w.Height = [Math]::Min([double]$script:Settings.Height, [System.Windows.SystemParameters]::WorkArea.Height)
    $u.logList.ItemsSource = $script:LogItems
    $u.btnRefresh.Content = New-IconContent '' 'E72C'; $u.btnFolder.Content = New-IconContent '' 'E8DA'
    $u.btnDetail.Content = New-IconContent '' 'E8A1'; $u.btnCopy.Content = New-IconContent '' 'E8C8'; $u.btnExport.Content = New-IconContent 'Eksport' 'EDE1'
    $u.btnDetailCopy.Content = New-IconContent '' 'E8C8' 11; $u.btnLog.Content = New-IconContent 'Dziennik' 'E81C' 12
    $u.btnCopyGuid.Content = New-IconContent 'Kopiuj GUID' 'E8C8'; $u.btnReport.Content = New-IconContent 'Raport' 'E8A5'

    $u.JobTimer = New-Object System.Windows.Threading.DispatcherTimer
    $u.JobTimer.Interval = [TimeSpan]::FromMilliseconds(120)
    $u.JobTimer.add_Tick({ Invoke-Safe { Complete-UiJob } })
    foreach ($pair in @(@('FilterTimer', { param($s, $e) $s.Stop(); Invoke-Safe { Update-ResultFilter } }), @('ListTimer', { param($s, $e) $s.Stop(); Invoke-Safe { Update-GpoList } }))) {
        $t = New-Object System.Windows.Threading.DispatcherTimer
        $t.Interval = [TimeSpan]::FromMilliseconds(220); $t.add_Tick($pair[1]); $u[$pair[0]] = $t
    }

    $u.wsGpo.add_Checked({ if (-not $script:UI.NavLock) { Invoke-Safe { Update-Nav 'gpo'; Show-View 'summary' } } })
    $u.wsDomain.add_Checked({ if (-not $script:UI.NavLock) { Invoke-Safe { Update-Nav 'domain'; Show-View 'all' } } })
    $u.btnPalette.add_Click({ Invoke-Safe { Show-Palette } })
    $u.btnTheme.add_Click({ Invoke-Safe { Switch-Theme } })
    $u.btnSettings.add_Click({ Invoke-Safe { Show-ConnectionDialog } })
    $u.btnRefresh.add_Click({ Invoke-Safe { Import-GpoListUi } })
    $u.btnFolder.add_Click({ Invoke-Safe { Select-OfflineFolder } })
    $u.btnReport.add_Click({ Invoke-Safe { Export-ReportUi } })
    $u.btnCopyGuid.add_Click({ Invoke-Safe { Set-ClipboardText "{$($script:State.Detail.Guid)}" 'Skopiowano GUID.' } })
    $u.btnCopy.add_Click({ Invoke-Safe { Copy-ResultRows } })
    $u.btnExport.add_Click({ Invoke-Safe { Export-ResultRows } })
    $u.btnDetailCopy.add_Click({ Invoke-Safe { Set-ClipboardText $script:UI.detailText.Text 'Skopiowano szczegóły.' } })
    $u.btnDetail.add_Click({ Invoke-Safe { $script:Settings.Detail = -not $script:Settings.Detail; Update-DetailPane } })
    $u.btnLog.add_Click({ Set-LogVisible ($script:UI.logPanel.Visibility -ne 'Visible') })
    $u.btnCancel.add_Click({ $global:GpoSync.Cancel = $true })
    $u.paramButton.add_Click({ Invoke-Safe { Invoke-ViewAction } })
    $u.paramText.add_KeyDown({ param($s, $e) if ([string]$e.Key -eq 'Return') { $e.Handled = $true; Invoke-Safe { Invoke-ViewAction } } })
    $u.filterBox.add_TextChanged({ if (-not $script:UI.FilterLock) { $script:UI.FilterTimer.Stop(); $script:UI.FilterTimer.Start() } })
    $u.gpoFilter.add_TextChanged({ $script:UI.ListTimer.Stop(); $script:UI.ListTimer.Start() })
    $u.gpoFilter.add_KeyDown({ param($s, $e) if ([string]$e.Key -eq 'Return') { $e.Handled = $true; Invoke-Safe { Search-GpoUi } } })
    $u.gpoList.add_SelectionChanged({ if (-not $script:UI.ListLock -and $script:UI.gpoList.SelectedItem) { Invoke-Safe { Open-GpoUi $script:UI.gpoList.SelectedItem.Gpo } } })
    $u.tree.add_SelectedItemChanged({ if (-not $script:UI.TreeLock -and $script:UI.tree.SelectedItem) { $script:State.Tree = $script:UI.tree.SelectedItem.Tag; Invoke-Safe { Update-ResultFilter } } })
    $u.grid.add_SelectionChanged({ $r = $script:UI.grid.SelectedItem; $script:UI.detailText.Text = if ($r) { [string]$r['__detail'] } else { '' }; $script:UI.detailText.ScrollToHome() })
    $u.grid.add_MouseDoubleClick({ if ($script:Views[$script:State.View].Ws -eq 'domain') { Invoke-Safe { Open-RowGpo } } })
    [void]$u.grid.CommandBindings.Add((New-Object System.Windows.Input.CommandBinding([System.Windows.Input.ApplicationCommands]::Copy, [System.Windows.Input.ExecutedRoutedEventHandler] { param($s, $e) $e.Handled = $true; Invoke-Safe { Copy-ResultRows } })))

    $menu = New-Object System.Windows.Controls.ContextMenu
    $menu.Style = Get-ThemeResource ([System.Windows.Controls.ContextMenu])
    Add-MenuItem $menu 'Kopiuj wiersze' 'E8C8' { Invoke-Safe { Copy-ResultRows } }
    Add-MenuItem $menu 'Kopiuj szczegóły' 'E8A1' { Invoke-Safe { Set-ClipboardText $script:UI.detailText.Text 'Skopiowano szczegóły.' } }
    Add-MenuItem $menu 'Otwórz ten GPO' 'E8D7' { Invoke-Safe { Open-RowGpo } }
    $u.grid.ContextMenu = $menu
    $u.grid.add_ContextMenuOpening({ $script:UI.grid.ContextMenu.Items[2].Visibility = if ($script:Views[$script:State.View].Ws -eq 'domain') { 'Visible' } else { 'Collapsed' } })
    $menu = New-Object System.Windows.Controls.ContextMenu
    Add-MenuItem $menu 'Kopiuj GUID' 'E8C8' { $i = $script:UI.gpoList.SelectedItem; if ($i) { $script:UI.Sel = $i; Invoke-Safe { Set-ClipboardText "{$($script:UI.Sel.Guid)}" 'Skopiowano GUID.' } } }
    Add-MenuItem $menu 'Kopiuj nazwę' 'E8C8' { $i = $script:UI.gpoList.SelectedItem; if ($i) { $script:UI.Sel = $i; Invoke-Safe { Set-ClipboardText $script:UI.Sel.Name 'Skopiowano nazwę.' } } }
    Add-MenuItem $menu 'Dodaj do ulubionych / usuń' 'E734' { $i = $script:UI.gpoList.SelectedItem; if ($i) { $script:UI.Sel = $i; Invoke-Safe { Switch-Favorite $script:UI.Sel.Gpo } } }
    $u.gpoList.ContextMenu = $menu

    $w.add_PreviewKeyDown({
            param($s, $e)
            $ctrl = [System.Windows.Input.Keyboard]::Modifiers -eq [System.Windows.Input.ModifierKeys]::Control
            $k = [string]$e.Key
            $action = if ($k -eq 'F5') { { if ($script:State.Offline) { Open-OfflineUi $script:State.Offline } else { Import-GpoListUi } } }
            elseif ($ctrl) { switch ($k) { 'K' { { Show-Palette } } 'F' { { [void]$script:UI.filterBox.Focus() } } 'G' { { [void]$script:UI.gpoFilter.Focus(); $script:UI.gpoFilter.SelectAll() } } 'L' { { Set-LogVisible ($script:UI.logPanel.Visibility -ne 'Visible') } } 'D1' { { Show-View 'summary' } } 'D2' { { Show-View 'all' } } } }
            if ($action) { $e.Handled = $true; Invoke-Safe $action }
        })
    $w.add_Closing({
            param($s, $e)
            if ([string]$s.WindowState -eq 'Normal') { $script:Settings.Width = [int]$s.ActualWidth; $script:Settings.Height = [int]$s.ActualHeight }
            Export-UiSettings
        })
    Update-DetailPane
    Update-StatusBar
}

function Invoke-ViewAction {
    switch ($script:State.View) {
        'search' { $t = $script:UI.paramText.Text.Trim(); if ($t) { Start-DomainScan 'search' $t } else { Show-Toast 'Wpisz szukany tekst.' 'warn' } }
        'catalog' { Start-DomainScan 'catalog' $script:UI.paramText.Text.Trim() }
        'audit' { Start-DomainScan 'audit' }
        'compare' { Start-CompareUi }
    }
}

function Show-GpoExplorer([string]$StartIdentity, [string]$StartPath) {
    Import-UiSettings
    if ($Domain) { $script:Settings.Domain = $Domain }
    if ($Server) { $script:Settings.Server = $Server }
    if ($AdmxPath) { $script:Settings.AdmxPath = $AdmxPath }
    Initialize-Worker
    $first = $true
    do {
        $script:State.Restart = $false
        $old = if ($script:UI.txtDomain) { $script:UI.txtDomain.Text } else { '' }
        New-MainWindow
        $script:UI.txtDomain.Text = $old
        Update-GpoList
        Show-View $script:State.View
        if ($first) {
            $script:UI.gpoFilter.Text = $StartIdentity
            if ($StartPath) { Open-OfflineUi $StartPath } else { Import-GpoListUi }
            $first = $false
        }
        [void]$script:UI.Window.ShowDialog()
        $script:UI.JobTimer.Stop()
    } while ($script:State.Restart)
    $global:GpoSync.Cancel = $true
    $script:Worker.Dispose()
}
#endregion

#region Raporty: HTML, CSV, JSON
$script:HtmlHead = @'
<!DOCTYPE html><html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>@@TITLE@@</title><style>
:root{--bg:#0F1318;--card:#161B22;--line:#242B36;--text:#E4E8EF;--mut:#8791A5;--acc:#8CC0FF;--ok:#5EE3AE;--warn:#FFC46B;--crit:#FF7A86}
@media(prefers-color-scheme:light){:root{--bg:#EEF1F5;--card:#fff;--line:#DCE1E8;--text:#1C2430;--mut:#5B6577;--acc:#1F5FC4;--ok:#0E8A5C;--warn:#A35F00;--crit:#C42B3B}}
@media print{:root{--bg:#fff;--card:#fff;--line:#ccc;--text:#000;--mut:#444;--acc:#000;--ok:#000;--warn:#000;--crit:#000}#q{display:none}}
body{margin:0;padding:28px;background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,sans-serif}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.mut{color:var(--mut)}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid var(--line);white-space:pre-wrap;overflow-wrap:anywhere}
th{color:var(--mut);font-weight:600}details{margin:0 0 8px}summary{cursor:pointer;padding:8px 10px;background:var(--card);border:1px solid var(--line);font-weight:600}details td details summary{border:0;padding:0;font-weight:400;color:var(--mut)}
#q{width:100%;max-width:460px;box-sizing:border-box;padding:9px 12px;background:var(--card);color:var(--text);border:1px solid var(--line);border-radius:7px;font:inherit}.crit{color:var(--crit);white-space:nowrap}.warn{color:var(--warn);white-space:nowrap}
</style></head><body>
'@
$script:HtmlFoot = @'
<script>var q=document.getElementById('q');if(q)q.oninput=function(){var w=q.value.toLowerCase().split(/\s+/).filter(Boolean);
document.querySelectorAll('tr.r').forEach(function(r){var t=(r.textContent+' '+(r.dataset.c||'')).toLowerCase();r.hidden=!w.every(function(x){return t.indexOf(x)>=0})});
document.querySelectorAll('details.g').forEach(function(d){d.hidden=!d.querySelector('tr.r:not([hidden])')})}</script></body></html>
'@

function ConvertTo-Html5([string]$Text) { return [System.Net.WebUtility]::HtmlEncode($Text) }

function Get-HtmlTable($Rows, [string]$Empty = 'Brak danych') {
    $rows = @($Rows)
    if (-not $rows.Count) { return "<p class=`"mut`">$(ConvertTo-Html5 $Empty)</p>" }
    $names = @($rows[0].PSObject.Properties.Name)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><thead><tr>')
    foreach ($n in $names) { [void]$sb.Append("<th>$(ConvertTo-Html5 $n)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $rows) {
        [void]$sb.Append('<tr class="r">')
        foreach ($n in $names) {
            $v = [string]$r.$n
            $c = if ($n -eq 'Ocena') { switch ($v) { 'Wysokie' { ' class="crit"' } 'Średnie' { ' class="warn"' } } } else { '' }
            [void]$sb.Append("<td$c>$(ConvertTo-Html5 $v)</td>")
        }
        [void]$sb.Append('</tr>')
    }
    return $sb.Append('</tbody></table>').ToString()
}

function Write-TextFile([string]$File, [string]$Text) {
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($File)
    [System.IO.File]::WriteAllText($full, $Text, (New-Object System.Text.UTF8Encoding($true)))
}

function Save-Rows($Rows, [string]$Path, [string]$Title) {
    switch ([System.IO.Path]::GetExtension($Path).ToLowerInvariant()) {
        '.json' { Write-TextFile $Path (ConvertTo-Json -InputObject @($Rows) -Depth 4) }
        '.html' { Write-TextFile $Path ($script:HtmlHead.Replace('@@TITLE@@', (ConvertTo-Html5 $Title)) + "<h1>$(ConvertTo-Html5 $Title)</h1><p class=`"mut`">$(Get-Date -Format 'yyyy-MM-dd HH:mm')</p><p><input id=`"q`" placeholder=`"Filtruj…`"></p>" + (Get-HtmlTable $Rows) + $script:HtmlFoot) }
        default { Write-TextFile $Path ((@($Rows | ConvertTo-Csv -NoTypeInformation -Delimiter ';')) -join "`r`n") }
    }
}

function Save-GpoJson($Gpo, [string]$File) {
    # Daty jako tekst ISO: Windows PowerShell 5.1 zapisałby je jako \/Date(...)\/
    $copy = $Gpo | Select-Object *
    foreach ($p in 'Created', 'Changed') { if ($copy.$p) { $copy.$p = $copy.$p.ToString('s') } }
    $copy.Files = @($Gpo.Files | Select-Object Path, Size, @{ n = 'Changed'; e = { $_.Changed.ToString('s') } }, Status, Settings)
    Write-TextFile $File ($copy | ConvertTo-Json -Depth 6)
}

function Save-GpoHtml($Gpo, [string]$File) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($script:HtmlHead.Replace('@@TITLE@@', (ConvertTo-Html5 "GPO $($Gpo.Name)")))
    [void]$sb.Append("<h1>$(ConvertTo-Html5 $Gpo.Name)</h1><p class=`"mut`">{$($Gpo.Guid)} • raport z $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p><p><input id=`"q`" placeholder=`"Filtruj raport…`"></p>")
    $pairs = Get-SummaryPairs $Gpo
    [void]$sb.Append('<h2>Podsumowanie</h2>' + (Get-HtmlTable @(foreach ($k in $pairs.Keys) { if ($pairs[$k]) { [pscustomobject]@{ 'Właściwość' = $k; 'Wartość' = $pairs[$k] } } })))
    [void]$sb.Append('<h2>Problemy</h2>' + (Get-HtmlTable @($Gpo.Issues | Select-Object @{ n = 'Ocena'; e = { $_.Severity } }, @{ n = 'Problem'; e = { $_.Problem } }, @{ n = 'Zalecenie'; e = { $_.Hint } }) 'Nie wykryto problemów'))
    if ($Gpo.Source -eq 'AD') {
        [void]$sb.Append('<h2>Linki</h2>' + (Get-HtmlTable @($Gpo.Links | Select-Object @{ n = 'Lokalizacja'; e = { $_.Location } }, @{ n = 'Rodzaj'; e = { $_.Kind } }, @{ n = 'Kolejność'; e = { $_.Order } }, @{ n = 'Włączony'; e = { Get-YesNo $_.Enabled } }, @{ n = 'Wymuszony'; e = { Get-YesNo $_.Enforced } }, @{ n = 'DN'; e = { $_.Dn } }) 'Brak linków'))
        [void]$sb.Append('<h2>Uprawnienia</h2>' + (Get-HtmlTable @($Gpo.Permissions | Select-Object @{ n = 'Tożsamość'; e = { $_.Name } }, @{ n = 'Typ'; e = { if ($_.Deny) { 'Odmowa' } else { 'Zezwolenie' } } }, @{ n = 'Prawa'; e = { $_.Rights } }, @{ n = 'SID'; e = { $_.Sid } })))
    }
    [void]$sb.Append("<h2>Ustawienia ($($Gpo.Settings.Count))</h2>")
    if (-not $Gpo.Settings.Count) { [void]$sb.Append('<p class="mut">Brak ustawień</p>') }
    foreach ($g in @($Gpo.Settings | Group-Object { "$($_.Scope) / $($_.Category)" } | Sort-Object Name)) {
        $cat = ConvertTo-Html5 $g.Name
        [void]$sb.Append("<details class=`"g`" open><summary>$cat ($($g.Count))</summary><table><thead><tr><th style=`"width:32%`">Ustawienie</th><th style=`"width:12%`">Stan</th><th>Wartość</th></tr></thead><tbody>")
        foreach ($s in $g.Group) {
            $more = (@($s.Raw, $s.Explain) | Where-Object { $_ }) -join "`n`n"
            [void]$sb.Append("<tr class=`"r`" data-c=`"$cat`"><td>$(ConvertTo-Html5 $s.Name)</td><td>$(ConvertTo-Html5 $s.State)</td><td>$(ConvertTo-Html5 $s.Value)$(if ($more) { "<details><summary>szczegóły</summary>$(ConvertTo-Html5 $more)</details>" })</td></tr>")
        }
        [void]$sb.Append('</tbody></table></details>')
    }
    [void]$sb.Append('<h2>Pliki</h2>' + (Get-HtmlTable @($Gpo.Files | Select-Object @{ n = 'Plik'; e = { $_.Path } }, @{ n = 'Rozmiar'; e = { $_.Size } }, @{ n = 'Zmieniono'; e = { $_.Changed.ToString('yyyy-MM-dd HH:mm') } }, @{ n = 'Odczyt'; e = { $_.Status } })))
    [void]$sb.Append($script:HtmlFoot)
    Write-TextFile $File $sb.ToString()
}
#endregion

#region Tryb konsolowy
function Write-GpoConsole($Gpo) {
    $head = { param($t) Write-Host ''; Write-Host $t -ForegroundColor Cyan }
    & $head "$($Gpo.Name)  {$($Gpo.Guid)}"
    $pairs = Get-SummaryPairs $Gpo
    foreach ($k in $pairs.Keys) { if ($pairs[$k] -and $k -notin 'Nazwa', 'GUID') { Write-Host ('  {0,-42} {1}' -f $k, ($pairs[$k] -replace "`n", "`n$(' ' * 45)")) } }
    if ($Gpo.Source -eq 'AD') {
        & $head "Linki ($($Gpo.Links.Count))"
        foreach ($l in $Gpo.Links) { Write-Host ('  {0,-9} {1}  [kolejność {2}{3}{4}]' -f $l.Kind, $l.Dn, $l.Order, $(if ($l.Enforced) { ', wymuszony' }), $(if (-not $l.Enabled) { ', wyłączony' })) }
        & $head 'Uprawnienia'
        foreach ($p in $Gpo.Permissions) { Write-Host ('  {0,-45} {1}{2}' -f $p.Name, $(if ($p.Deny) { 'ODMOWA: ' }), $p.Rights) }
    }
    & $head "Ustawienia ($($Gpo.Settings.Count))"
    foreach ($g in @($Gpo.Settings | Group-Object { "$($_.Scope) / $($_.Category)" } | Sort-Object Name)) {
        Write-Host "  $($g.Name)" -ForegroundColor DarkCyan
        foreach ($s in $g.Group) {
            Write-Host "    $($s.Name)  [$($s.State)]"
            if ($s.Value) { Write-Host ('      ' + ($s.Value -replace "`n", "`n      ")) -ForegroundColor Gray }
        }
    }
    & $head "Problemy ($($Gpo.Issues.Count))"
    foreach ($i in $Gpo.Issues) { Write-Host "  [$($i.Severity)] $($i.Problem) – $($i.Hint)" -ForegroundColor $(switch ($i.Severity) { 'Wysokie' { 'Red' } 'Średnie' { 'Yellow' } default { 'Gray' } }) }
    if (-not $Gpo.Issues.Count) { Write-Host '  Nie wykryto problemów' -ForegroundColor Green }
}

function Invoke-GpoConsole {
    $script:AdmxPath = $AdmxPath
    if ($Path) { $all = @(Get-OfflineGpoList $Path) }
    else { [void](Connect-GpoDomain -Domain $Domain -Server $Server); $all = @(Get-GpoList) }
    if ($List) { $all | Sort-Object Name | Select-Object Name, Guid, Status, @{ n = 'Links'; e = { $_.Links.Count } }, Created, Changed, Source; return }
    $read = { param($g) if ($g.Source -eq 'AD') { Get-GpoDetail $g.Guid } else { Get-OfflineGpoDetail $g.Folder $g } }
    if ($Find) {
        foreach ($g in $all) {
            Write-Progress -Activity 'Przeszukiwanie GPO' -Status $g.Name
            try { $d = & $read $g } catch { Write-Warning "$($g.Name): $($_.Exception.Message)"; continue }
            foreach ($s in $d.Settings) { if (Test-TextMatch (Get-SettingSearchText $s) $Find) { [pscustomobject]@{ Gpo = $d.Name; Guid = $d.Guid; Scope = $s.Scope; Category = $s.Category; Setting = $s.Name; State = $s.State; Value = $s.Value } } }
        }
        Write-Progress -Activity 'Przeszukiwanie GPO' -Completed
        return
    }
    if ($FindPolicy) {
        Import-AdmxIndex -Path $AdmxPath
        if (-not $script:Admx.Policies.Count) { throw 'Nie znaleziono szablonów ADMX. Podaj ich folder w parametrze -AdmxPath.' }
        $complete = $true
        $details = @(foreach ($g in $all) {
                Write-Progress -Activity 'Odczyt GPO' -Status $g.Name
                try { $d = & $read $g } catch { Write-Warning "$($g.Name): $($_.Exception.Message)"; $complete = $false; continue }
                if (-not @($d.Files).Count -or @($d.Files | Where-Object { $_.Status -eq 'Błąd odczytu' }).Count) { Write-Warning "$($g.Name): nie wszystkie pliki udało się odczytać"; $complete = $false }
                $d
            })
        Write-Progress -Activity 'Odczyt GPO' -Completed
        Find-AdmxPolicy -Text $FindPolicy -Details $details -Complete $complete | Sort-Object Name, Scope | Select-Object Name, Scope, State, @{ n = 'Gpo'; e = { @($_.Gpos | ForEach-Object { "$($_.Gpo): $($_.State)" }) -join '; ' } }, Category, Registry
        return
    }
    $hit = if ($Identity) { @(Find-Gpo -Identity $Identity -List $all) } else { $all }
    if (-not $hit.Count) {
        if (-not $Identity) { throw "W folderze nie ma GPO: $Path" }
        $info = Get-UnknownGuidInfo $Identity
        if (-not $info.Folder) { throw $info.Text }
        Write-Warning $info.Text
        $g = New-GpoRecord; $g.Source = 'Osierocony folder SYSVOL'; $g.Name = '(brak w AD)'; $g.Status = 'Usunięty z AD'; $g.Folder = $info.Folder; $g.Guid = Get-GuidFromText $info.Folder
        $hit = @($g)
    }
    if ($hit.Count -gt 1) {
        Write-Warning "Pasujących GPO: $($hit.Count). Podaj pełny GUID."
        $hit | Sort-Object Name | Select-Object Name, Guid, Status
        return
    }
    $gpo = & $read $hit[0]
    if ($HtmlReport) { Save-GpoHtml $gpo $HtmlReport; Write-Host "Raport HTML: $HtmlReport" }
    if ($JsonReport) { Save-GpoJson $gpo $JsonReport; Write-Host "Raport JSON: $JsonReport" }
    if ($PassThru) { $gpo } elseif (-not $HtmlReport -and -not $JsonReport) { Write-GpoConsole $gpo }
}
#endregion

#region Uruchomienie
. $script:EngineSource

if (-not $Gui -and ($Identity -or $List -or $Find -or $FindPolicy -or $Path -or $HtmlReport -or $JsonReport -or $PassThru)) {
    Invoke-GpoConsole
    return
}

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) { throw 'Okno programu działa tylko w systemie Windows.' }
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
    # WPF wymaga wątku STA - ten sam PowerShell uruchomiony ponownie z tymi samymi parametrami
    $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($p in $PSBoundParameters.GetEnumerator()) { $relaunch += "-$($p.Key)"; if ($p.Value -isnot [switch]) { $relaunch += "`"$($p.Value)`"" } }
    Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $relaunch
    return
}
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Data
Show-GpoExplorer -StartIdentity $Identity -StartPath $Path
#endregion
