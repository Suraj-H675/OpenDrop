param(
    [Parameter(Mandatory)][string]$Dll,
    [Parameter(Mandatory)][string]$Dumpbin
)
$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathFullyQualified($Dll) -or -not [IO.Path]::IsPathFullyQualified($Dumpbin) -or
    [IO.Path]::GetFileName($Dumpbin) -ine 'dumpbin.exe') { throw 'Exact native artifact/tool paths required' }
$expected = @('opendrop_identity_status_v1', 'opendrop_identity_setup_v1')
$exports = @(& $Dumpbin /nologo /exports $Dll)
if ($LASTEXITCODE -ne 0) { throw 'Enrollment export inspection failed' }
$rows = @($exports | Where-Object { $_ -match '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+\S+' })
if ($rows.Count -ne 2) { throw 'Unexpected enrollment DLL export row count' }
foreach ($name in $expected) {
    $symbol = [regex]::Escape($name)
    # MSVC may print the identical debug symbol after "=". Only that exact
    # self-name is accepted; arbitrary aliases or forwarder descriptions fail.
    if (@($rows | Where-Object { $_ -cmatch "^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+$symbol(?:\s+=\s+$symbol)?\s*$" }).Count -ne 1) {
        throw 'Missing or decorated enrollment export row'
    }
}

# Inspect the actual PE export directory independently of dumpbin's textual
# rendering. All table offsets must stay within the file-backed sections.
$size = (Get-Item -LiteralPath $Dll).Length
if ($size -lt 512 -or $size -gt 16777216 -or -not [BitConverter]::IsLittleEndian) { throw 'Invalid enrollment PE bounds' }
$bytes = [IO.File]::ReadAllBytes($Dll)
function Read-U16([long]$offset) {
    if ($offset -lt 0 -or $offset + 2 -gt $bytes.LongLength) { throw 'Invalid PE offset' }
    return [BitConverter]::ToUInt16($bytes, [int]$offset)
}
function Read-U32([long]$offset) {
    if ($offset -lt 0 -or $offset + 4 -gt $bytes.LongLength) { throw 'Invalid PE offset' }
    return [BitConverter]::ToUInt32($bytes, [int]$offset)
}
if ((Read-U16 0) -ne 0x5A4D) { throw 'Not an MZ image' }
$pe = [long](Read-U32 0x3C)
if ((Read-U32 $pe) -ne 0x4550 -or (Read-U16 ($pe + 4)) -ne 0x8664) { throw 'Not an AMD64 PE image' }
$sectionCount = Read-U16 ($pe + 6)
$optionalSize = Read-U16 ($pe + 20)
$optional = $pe + 24
if ($sectionCount -lt 1 -or $sectionCount -gt 96 -or $optionalSize -lt 120 -or
    (Read-U16 $optional) -ne 0x20B -or (Read-U32 ($optional + 108)) -lt 1) { throw 'Invalid PE32+ optional header' }
$exportRva = [long](Read-U32 ($optional + 112))
$exportSize = [long](Read-U32 ($optional + 116))
if ($exportRva -le 0 -or $exportSize -lt 40) { throw 'Missing PE export directory' }
$sections = @()
for ($i = 0; $i -lt $sectionCount; $i++) {
    $s = $optional + $optionalSize + 40 * $i
    if ($s + 40 -gt $bytes.LongLength) { throw 'Truncated PE section table' }
    $name = [Text.Encoding]::ASCII.GetString($bytes, [int]$s, 8).TrimEnd([char]0)
    $sections += [pscustomobject]@{
        Name = $name
        VA = [long](Read-U32 ($s + 12))
        VirtualSize = [long](Read-U32 ($s + 8))
        RawOffset = [long](Read-U32 ($s + 20))
        RawSize = [long](Read-U32 ($s + 16))
        Flags = Read-U32 ($s + 36)
    }
}
function Resolve-Rva([long]$rva, [long]$need) {
    if ($rva -lt 1 -or $need -lt 1) { throw 'Invalid PE RVA' }
    $matches = @($sections | Where-Object {
        $rva -ge $_.VA -and ($rva + $need) -le ($_.VA + $_.VirtualSize) -and
        ($rva + $need) -le ($_.VA + $_.RawSize)
    })
    if ($matches.Count -ne 1) { throw 'Unmapped or ambiguous PE RVA' }
    $section = $matches[0]
    $offset = $section.RawOffset + ($rva - $section.VA)
    if ($offset -lt 0 -or $offset + $need -gt $bytes.LongLength) { throw 'PE RVA outside file' }
    return [pscustomobject]@{ Offset=$offset; Section=$section }
}
$directory = (Resolve-Rva $exportRva $exportSize).Offset
$base = Read-U32 ($directory + 16)
$functionCount = Read-U32 ($directory + 20)
$nameCount = Read-U32 ($directory + 24)
if ($base -ne 1 -or $functionCount -ne 2 -or $nameCount -ne 2) { throw 'Unexpected PE export ordinal/function/name counts' }
$functions = (Resolve-Rva (Read-U32 ($directory + 28)) 8).Offset
$names = (Resolve-Rva (Read-U32 ($directory + 32)) 8).Offset
$ordinals = (Resolve-Rva (Read-U32 ($directory + 36)) 4).Offset
$seenNames = @()
$seenOrdinals = @()
$seenRvas = @()
for ($i = 0; $i -lt 2; $i++) {
    $nameRva = [long](Read-U32 ($names + 4 * $i))
    $text = [Text.StringBuilder]::new()
    $terminated = $false
    for ($j = 0; $j -lt 64; $j++) {
        $at = (Resolve-Rva ($nameRva + $j) 1).Offset
        $ch = $bytes[[int]$at]
        if ($ch -eq 0) { $terminated = $true; break }
        if ($ch -gt 127) { throw 'Non-ASCII export name' }
        [void]$text.Append([char]$ch)
    }
    $name = $text.ToString()
    if (-not $terminated -or $name -cnotin $expected -or $name -cin $seenNames) { throw 'Unexpected PE export name' }
    $ordinal = Read-U16 ($ordinals + 2 * $i)
    if ($ordinal -ge 2 -or $ordinal -in $seenOrdinals) { throw 'Unexpected PE export ordinal' }
    $rva = [long](Read-U32 ($functions + 4 * $ordinal))
    if ($rva -ge $exportRva -and $rva -lt ($exportRva + $exportSize)) { throw 'Forwarded enrollment export refused' }
    $target = Resolve-Rva $rva 1
    if ($rva -in $seenRvas -or $target.Section.Name -cne '.text' -or
        ($target.Section.Flags -band 0x20000000) -eq 0) { throw 'Enrollment export is not distinct executable code' }
    $seenNames += $name
    $seenOrdinals += $ordinal
    $seenRvas += $rva
}
Write-Host 'Verified exactly two native enrollment exports, ordinals and non-forwarded executable RVAs.'