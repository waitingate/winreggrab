# Checks winreggrab.exe on a throwaway key, HKCU\Software\winreggrab_test: save, delete, import, compare.
$exe = Join-Path $PSScriptRoot 'winreggrab.exe'
$key = 'HKCU\Software\winreggrab_test'
$ps = 'HKCU:\Software\winreggrab_test'
$dir = Join-Path $env:TEMP ('winreggrab_test_' + [guid]::NewGuid().ToString('N'))
$script:failed = 0

function Test-That($what, $ok) {
    if ($ok) { "ok    $what" } else { "FAIL  $what"; $script:failed++ }
}
function Get-Dump($root) {
    foreach ($k in @(Get-Item $root) + @(Get-ChildItem $root -Recurse) | Sort-Object Name) {
        $k.Name
        foreach ($n in $k.GetValueNames() | Sort-Object) {
            $v = $k.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
            '{0}|{1}|{2}' -f $n, $k.GetValueKind($n), (ConvertTo-Json @($v) -Compress)
        }
    }
}

if (Test-Path $ps) { "$key already exists, remove it first"; exit 1 }
New-Item -ItemType Directory $dir | Out-Null
try {
    $cjk = [string][char]0x4E2D + [char]0x6587
    # everything in match\ must be saved
    $m = New-Item "$ps\match" -Force
    $m.Close()
    $m = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\winreggrab_test\match', $true)
    $m.SetValue('x567_ip', '192.168.1.10')
    $m.SetValue('X567_Upper', 'upper case name')
    $m.SetValue('data', 'has x567 inside')
    $m.SetValue('', 'default x567')
    $m.SetValue('x567_dword', 123456, 'DWord')
    $m.SetValue('x567_qword', 12345678901234, 'QWord')
    $m.SetValue('x567_empty', '')
    $m.SetValue('x567_quote " and \', 'C:\dir\"quoted"\')
    $m.SetValue('x567_lines', "one`r`ntwo")
    $m.SetValue("x567_$cjk", $cjk)
    $m.SetValue('expand', '%TEMP%\x567', 'ExpandString')
    $m.SetValue('multi', [string[]]('one', 'x567', 'three'), 'MultiString')
    $m.SetValue('binary_utf16', [byte[]](,1 + [Text.Encoding]::Unicode.GetBytes('ax567b')), 'Binary')
    $m.SetValue('binary_ascii', [Text.Encoding]::ASCII.GetBytes('ax567b'), 'Binary')
    $m.SetValue('x567_long', [byte[]](0..255), 'Binary')
    $m.SetValue('x567_no_bytes', [byte[]]@(), 'Binary')
    # Unicode line breaks must not end a line in the .reg file
    $breaks = -join [char[]](0x85, 0x2028, 0x2029)
    $m.SetValue("x567_${breaks}[HKEY_CURRENT_USER]$breaks", "a${breaks}[HKEY_CURRENT_USER\Software\winreggrab_test\injected]${breaks}b")
    $m.SetValue('x567_'.PadRight(16383, 'n'), 'the longest name')
    # only a zero and a line end can't be in a name in the .reg file
    $odd = -join [char[]](1, 9, 27)
    $m.SetValue("x567_$odd", "a${odd}b")
    $m.CreateSubKey("x567_$odd").Close()
    $m.Close()
    # a key with the text in its name is saved whole, empty subkeys included
    New-Item "$ps\key_x567\sub\empty" -Force | Out-Null
    Set-ItemProperty "$ps\key_x567\sub" plain 'no text here'
    New-Item "$ps\key_x567\a${breaks}[b] c" -Force | Out-Null
    Set-ItemProperty -LiteralPath "$ps\key_x567\a${breaks}[b] c" plain 'no text here'
    # these must not be saved
    New-Item "$ps\other" -Force | Out-Null
    Set-ItemProperty "$ps\other" x56 'x 567'

    $all = Join-Path $dir 'all.reg'
    & $exe x567 $key -o $all *> $null
    Test-That 'finds and saves' ($LASTEXITCODE -eq 0)
    $text = [IO.File]::ReadAllText($all)
    Test-That 'leaves out values without the text' (-not $text.Contains('winreggrab_test\other'))
    & $exe x567 $key -o $all *> $null
    Test-That 'does not overwrite a file' ($LASTEXITCODE -eq 2 -and [IO.File]::ReadAllText($all) -eq $text)

    $vals = Join-Path $dir 'values.reg'
    & $exe x567 -v -d $key -o $vals *> $null
    $text = [IO.File]::ReadAllText($vals)
    Test-That '-v -d ignores key names' ($text.Contains('x567_ip') -and -not $text.Contains('key_x567'))
    $data = Join-Path $dir 'data.reg'
    & $exe x567 -d $key -o $data *> $null
    $text = [IO.File]::ReadAllText($data)
    Test-That '-d finds data' ($text.Contains('"data"=') -and $text.Contains('"multi"=') -and $text.Contains('"binary_ascii"='))
    Test-That '-d ignores key and value names' (-not $text.Contains('x567_ip') -and -not $text.Contains('key_x567'))
    $txt = Join-Path $dir 'text.reg'
    & $exe x567 -t $key -o $txt *> $null
    $text = [IO.File]::ReadAllText($txt)
    Test-That '-t does not look inside binary data' ($text.Contains('"multi"=') -and $text.Contains('"expand"=') -and -not $text.Contains('"binary_'))
    Test-That '-t keeps binary values found by name' ($text.Contains('"x567_long"='))
    & $exe no_such_text_9f3a $key -o (Join-Path $dir 'none.reg') *> $null
    Test-That 'nothing found: exit 1, no file' ($LASTEXITCODE -eq 1 -and -not (Test-Path (Join-Path $dir 'none.reg')))

    & $exe -dt -- -x567 $key *> $null
    Test-That '-- ends the options' ($LASTEXITCODE -eq 1)
    & $exe x567 -z $key *> $null
    Test-That 'unknown option: exit 2' ($LASTEXITCODE -eq 2)

    Push-Location $dir
    $count = @(Get-ChildItem $dir).Count
    $list = (& $exe x567 $key 2>$null) -join "`n"
    Test-That 'without -s it shows matches and writes no file' ($LASTEXITCODE -eq 0 -and $list.Contains('x567_ip = 192.168.1.10') -and @(Get-ChildItem $dir).Count -eq $count)
    Pop-Location
    $none = (& $exe x567 $key -o (Join-Path $dir 'missing\a.reg') 2>&1) -join "`n"
    Test-That 'wrong folder: exit 2 before searching' ($LASTEXITCODE -eq 2 -and -not $none.Contains('Searching'))
    & $exe x567 $key -o (Join-Path $dir 'back:up.reg') *> $null
    Test-That 'a colon in the file name: exit 2, no file' ($LASTEXITCODE -eq 2 -and -not (Test-Path (Join-Path $dir 'back')))
    $list = (& $exe 'winreggrab_test\KEY_x567' $key 2>$null) -join "`n"
    Test-That 'a text with a backslash finds key paths' ($list.Contains('key_x567\sub') -and -not $list.Contains('match'))
    $said = (& $exe 'Computer\HKEY_CURRENT_USER\Software\winreggrab_test\other\' "$key\match" 2>&1) -join "`n"
    Test-That 'a path that is not found: tells that there is such a key' ($LASTEXITCODE -eq 1 -and $said.EndsWith('* "HKEY_CURRENT_USER\Software\winreggrab_test\other"'))
    foreach ($text in 'HKCU\no_such_key_9f3a', 'Software\Classes', '\') {
        $said = (& $exe $text "$key\match" -k -e 2>&1) -join "`n"
        Test-That "but not for $text" ($LASTEXITCODE -eq 1 -and -not $said.Contains('there is such a key'))
    }
    $far = ('a' * 300) + 'far_text' + ('b' * 300)
    Set-ItemProperty "$ps\other" far $far
    $list = (& $exe far_text $key 2>$null) -join "`n"
    Test-That 'a long text is only cut in a console' ($list.Contains($far))

    # where to look and how to compare. Names returns the value names found, in order.
    $c = New-Item "$ps\compare" -Force
    $c.Close()
    foreach ($n in 'q7', 'Q7_ip', 'q7a', 'my_q7', 'literal') { Set-ItemProperty "$ps\compare" $n 'none' }
    Set-ItemProperty "$ps\compare" 'literal' 'a*q7?b'
    Set-ItemProperty "$ps\compare" 'space' 'has q7 23 inside'
    New-ItemProperty "$ps\compare" 'list' -PropertyType MultiString -Value 'one', 'q7' | Out-Null
    New-ItemProperty "$ps\compare" 'bytes' -PropertyType Binary -Value ([Text.Encoding]::Unicode.GetBytes("ab`0q7`0")) | Out-Null
    New-Item "$ps\compare\q7key" | Out-Null
    Set-ItemProperty "$ps\compare\q7key" inkey 1
    function Names {
        $out = & $exe @args "$key\compare" 2>$null
        if ($LASTEXITCODE -notin 0, 1) { return "exit $LASTEXITCODE" }
        (@($out | Where-Object { $_ -match '^    (.+?) = ' } | ForEach-Object { ($_ -split ' = ')[0].Trim() }) | Sort-Object) -join ' '
    }
    function Test-Names($what, $got, $want) {
        $want = (-split $want | Sort-Object) -join ' '
        Test-That "$what" ($got -ceq $want)
        if ($got -cne $want) { "      got: $got"; "      want: $want" }
    }
    Test-Names 'plain text: anywhere' (Names q7) 'q7 Q7_ip q7a my_q7 literal space list bytes inkey'
    Test-Names '-k: only key names' (Names q7 -k) 'inkey'
    Test-Names '-v: only value names' (Names q7 -v) 'q7 Q7_ip q7a my_q7'
    Test-Names '-d: only data' (Names q7 -d) 'literal space list bytes'
    Test-Names '-k -v' (Names q7 -k -v) 'q7 Q7_ip q7a my_q7 inkey'
    Test-Names '-kd in one word' (Names q7 -kd) 'literal space list bytes inkey'
    Test-Names 'q7*: starts with' (Names 'q7*') 'q7 Q7_ip q7a list bytes inkey'
    Test-Names '*q7: ends with' (Names '*q7') 'q7 my_q7 list bytes'
    Test-Names 'q7?: one more character' (Names 'q7?') 'q7a'
    Test-Names '*q7* is the same as q7' (Names '*q7*') (Names q7)
    Test-Names '-e: exactly' (Names q7 -e) 'q7 list bytes'
    Set-ItemProperty "$ps\compare" 'fits' 'aXq7Yb'
    Test-Names '-e: * and ? are plain' (Names 'a*q7?b' -e) 'literal'
    Remove-ItemProperty "$ps\compare" 'fits'
    Test-Names '-e: one letter of a text in binary data is no match' (Names a -e -d) ''
    Test-Names '-c: same case' (Names Q7 -c) 'Q7_ip'
    & $exe KEY_X567 "$key\KEY_X567" -k -c *> $null
    Test-That '-c: the case of the key, not as typed' ($LASTEXITCODE -eq 1)
    $list = (& $exe key_x567 "$key\KEY_X567".ToUpperInvariant() -k -c 2>$null) -join "`n"
    Test-That '-c finds a key typed in another case' ($list.Contains('winreggrab_test\key_x567\sub'))
    Test-Names '-t with a pattern' (Names 'q7*' -d -t) 'list'
    Test-Names 'text with a space' (Names 'q7 23') 'space'
    Test-Names '-x skips a key' (Names q7 -x "$key\compare\q7key") 'q7 Q7_ip q7a my_q7 literal space list bytes'
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Test-Names '-x knows the other name of a key' (Names q7 -k -x "HKU\$sid\Software\winreggrab_test\compare\q7key") ''
    Test-Names '-x with a doubled backslash' (Names q7 -k -x 'HKCU\Software\\winreggrab_test\compare\q7key') ''
    Test-Names 'end of a path, exactly' (Names 'compare\q7key' -e) 'inkey'
    Test-Names 'end of a path, not exactly' (Names 'compare\q7' -e) ''

    Push-Location $dir
    New-Item -ItemType File 'q7_file.reg' | Out-Null
    Test-Names 'q7* is not replaced by file names' (Names 'q7*') 'q7 Q7_ip q7a list bytes inkey'
    Remove-Item 'q7_file.reg'
    $codes = foreach ($i in 1..3) { & $exe q7 -s "$key\compare" *> $null; $LASTEXITCODE }
    Test-That '-s saves in the current folder, also three times in a second' (@(Get-ChildItem 'q7_*.reg').Count -eq 3 -and "$codes" -eq '0 0 0')
    Pop-Location

    foreach ($form in 'HKCU:\Software\winreggrab_test', 'Computer\HKEY_CURRENT_USER\Software\winreggrab_test', "$cjk\HKEY_CURRENT_USER\Software\winreggrab_test") {
        & $exe x567 $form *> $null
        Test-That "key written as $($form.Split('\')[0])" ($LASTEXITCODE -eq 0)
    }
    $said = (& $exe x567 23 2>&1) -join "`n"
    Test-That 'a second word that is no key: exit 2 and the quoted form' ($LASTEXITCODE -eq 2 -and $said.Contains('"x567 23"'))
    $said = (& $exe -- -x567 23 2>&1) -join "`n"
    Test-That 'the same for a text with a -' ($LASTEXITCODE -eq 2 -and $said.Contains('-- "-x567 23"'))
    $said = (& $exe x567 HKCU\Software\my key 2>&1) -join "`n"
    Test-That 'a key with a space: the hint quotes the key' ($LASTEXITCODE -eq 2 -and $said.Contains('"x567" "HKCU\Software\my key"'))
    & $exe '*' HKCC -x 'HKLM\SYSTEM\CurrentControlSet\Hardware Profiles\Current' *> $null
    Test-That '-x knows the other name of HKCC' ($LASTEXITCODE -eq 1)
    & $exe '*' HKLM\SOFTWARE\Classes\WOW6432Node\CLSID -k -x HKLM\SOFTWARE\WOW6432Node\Classes\CLSID *> $null
    Test-That '-x knows the other name of the 32-bit classes' ($LASTEXITCODE -eq 1)
    foreach ($pair in ('HKCU\Software', 'HKCU'), ('HKCU\Software\Classes', 'HKCU'),
                      ('HKLM\SOFTWARE\Classes\WOW6432Node\CLSID', 'HKLM\SOFTWARE\WOW6432Node'),
                      ('HKU\.DEFAULT\Software', 'HKU\S-1-5-18'), ('HKU\S-1-5-18\Software', 'HKU\.DEFAULT')) {
        & $exe '*' $pair[0] -k -x $pair[1] *> $null
        Test-That "-x $($pair[1]) skips $($pair[0])" ($LASTEXITCODE -eq 1)
    }
    # these are links in every 64-bit Windows
    foreach ($pair in ('HKLM\SOFTWARE\WOW6432Node\Policies', 'HKLM\SOFTWARE\Policies'),
                      ('HKLM\SOFTWARE\Policies', 'HKLM\SOFTWARE\WOW6432Node\Policies'),
                      ('HKCR\WOW6432Node\AppID', 'HKCR\AppID'), ('HKCR\AppID', 'HKCR\WOW6432Node\AppID')) {
        & $exe '*' $pair[0] -k -x $pair[1] *> $null
        Test-That "-x $($pair[1]) skips the link $($pair[0])" ($LASTEXITCODE -eq 1)
    }
    $fonts = 'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion'
    & $exe 'Arial (TrueType)' "HKLM\$fonts" -v -e *> $null
    Test-That 'follows a link that leads out of the key' ($LASTEXITCODE -eq 0)
    & $exe 'Arial (TrueType)' "HKLM\$fonts" -v -e -x 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts' *> $null
    Test-That '-x skips a key behind a link' ($LASTEXITCODE -eq 1)
    $list = (& $exe '*' 'HKLM\SYSTEM\CurrentControlSet\Hardware Profiles' -v 2>$null) -join "`n"
    Test-That 'a link in the key does not list anything twice' ($LASTEXITCODE -in 0, 1 -and -not $list.Contains('Profiles\Current'))
    & $exe 'Current\Software' 'HKLM\SYSTEM\CurrentControlSet\Hardware Profiles' -k -e *> $null
    Test-That 'but a path through the link is found' ($LASTEXITCODE -eq 0)
    foreach ($pair in ('Policies\Microsoft', $false), ('Classes\AppID', $false), ('Microsoft\Windows\CurrentVersion\Run', $true)) {
        $said = (& $exe no_such_text_9f3a "HKLM\SOFTWARE\$($pair[0])" -v -e 2>&1) -join "`n"
        Test-That "$($pair[0]) has a 32-bit copy: $($pair[1])" ($LASTEXITCODE -eq 1 -and $said.Contains('own copy') -eq $pair[1])
    }
    & $exe x567 HKCR\.txt -x HKLM\SOFTWARE\Classes\.txt *> $null
    Test-That '-x with another root in HKCR: exit 2' ($LASTEXITCODE -eq 2)
    & $exe '*' HKCR\.txt -x HKCR\.txt *> $null
    Test-That '-x with an HKCR key in HKCR' ($LASTEXITCODE -eq 1)
    & $exe x567 $key -x *> $null
    Test-That '-x without a key: exit 2' ($LASTEXITCODE -eq 2)
    & $exe x567 $key -x 'HKCU\no_such_key_9f3a' *> $null
    Test-That '-x with a wrong key: exit 2' ($LASTEXITCODE -eq 2)
    New-ItemProperty "$ps\compare" 'port' -PropertyType DWord -Value 8080 | Out-Null
    New-ItemProperty "$ps\compare" 'big' -PropertyType QWord -Value 12345678901234 | Out-Null
    Test-Names 'a number: decimal' (Names 8080 -d) 'port'
    Test-Names 'a number: hex' (Names 0x1F90 -d) 'port'
    Test-Names 'a number: 64 bits' (Names 12345678901234 -d) 'big'
    Test-Names 'a number: not a part of one' (Names 808 -d) ''
    Test-Names 'a number: with a pattern' (Names '808*' -d) 'port'
    Test-Names 'a number: with a hex pattern' (Names '0x1f*' -d) 'port'
    Test-Names 'a number: with the end of the hex form' (Names '*f90' -d) 'port'
    Test-Names 'a number: hex needs 0x or a * in front' (Names '1f9*' -d) ''
    Test-Names 'a number: the x of 0x1f90 is no text' (Names '*x1f90' -d) ''
    Test-Names '-v leaves numbers out' (Names 8080 -v) ''

    # the list in a file
    Set-ItemProperty "$ps\compare" 'long' ('zq5' + $cjk + ('L' * 300))
    $txt = Join-Path $dir 'list.txt'
    & $exe zq5 "$key\compare" -o $txt *> $null
    $bytes = [IO.File]::ReadAllBytes($txt)
    $list = [IO.File]::ReadAllText($txt)
    Test-That '-o list.txt: UTF-8, long data in full' ($LASTEXITCODE -eq 0 -and $bytes[0] -eq 0xEF -and $list.Contains($cjk + ('L' * 300)))
    Test-That '-o list.txt is a list, not a .reg file' (-not $list.Contains('Windows Registry Editor'))

    $csv = Join-Path $dir 'list.csv'
    $said = (& $exe zq5 "$key\compare" -o $csv 2>&1) -join "`n"
    Test-That '-o with another ending: exit 2 before searching' ($LASTEXITCODE -eq 2 -and -not (Test-Path $csv) -and -not $said.Contains('Searching'))

    # non-ASCII text in binary data, at an odd offset
    foreach ($e in 'UTF8', 'Unicode') {
        New-ItemProperty "$ps\compare" "in_$e" -PropertyType Binary -Value ([byte[]](,1 + [Text.Encoding]::$e.GetBytes($cjk + 'zq7'))) | Out-Null
    }
    Test-Names 'other letters in binary data' (Names ($cjk + 'ZQ7') -d) 'in_UTF8 in_Unicode'
    Test-Names '? is one of them, UTF-8' (Names '???zq7' -d) 'in_UTF8'
    Test-Names '? is one of them, UTF-16' (Names '??zq7' -d) 'in_Unicode'
    Set-ItemProperty "$ps\compare" 'pair' ('zq8' + [char]::ConvertFromUtf32(0x1F600))
    Test-Names '? is one of them, a pair' (Names 'zq8?' -d) 'pair'
    Test-Names '-t skips them' (Names ($cjk + 'zq7') -d -t) ''

    $said = (& $exe zq5 "$key\compare" -o (Join-Path $dir 'one.reg') -o (Join-Path $dir 'two.txt') 2>&1) -join "`n"
    Test-That '-o twice: exit 2 before searching' ($LASTEXITCODE -eq 2 -and -not $said.Contains('Searching'))

    # names that a .reg file can't hold
    $m = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\winreggrab_test\compare', $true)
    $m.SetValue("line`nzq6", 'x')
    $bad = Join-Path $dir 'bad.reg'
    $said = (& $exe zq6 "$key\compare" -o $bad 2>&1) -join "`n"
    Test-That 'nothing can be saved: exit 2, no file' ($LASTEXITCODE -eq 2 -and -not (Test-Path $bad) -and -not $said.Contains('Saved'))
    $m.SetValue('good_zq6', 'x')
    $m.Close()
    $said = (& $exe zq6 "$key\compare" -o $bad 2>&1) -join "`n"
    Test-That 'only a part can be saved: exit 2' ($LASTEXITCODE -eq 2 -and (Test-Path $bad) -and $said.Contains('1 value not saved'))
    & $exe zq6 "$key\compare" *> $null
    Test-That 'only showing them is no error' ($LASTEXITCODE -eq 0)
    Remove-Item "$ps\compare" -Recurse

    # search a key while another thread changes it. The changes have to be in front of what it looks
    # for: subkeys stay in the order of their names, but a value that is written again goes to the end
    $busy = New-Item "$ps\busy" -Force
    $busy.Close()
    $busy = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\winreggrab_test\busy', $true)
    foreach ($i in 1..300) {
        $busy.SetValue("come$i", 1)
        foreach ($n in "come$i", "stay_zq8_$i") { $busy.CreateSubKey($n).Close() }
    }
    $flag = [hashtable]::Synchronized(@{ stop = $false })
    $changer = [PowerShell]::Create().AddScript({
        param($k, $flag)
        while (-not $flag.stop) {
            foreach ($i in 1..300) {
                $k.DeleteValue("come$i"); $k.SetValue("come$i", 1)
                $k.DeleteSubKey("come$i"); $k.CreateSubKey("come$i").Close()
            }
        }
    }).AddArgument($busy).AddArgument($flag)
    $job = $changer.BeginInvoke()
    $missed = 0; $twice = 0; $gone = 0
    try {
        foreach ($i in 1..60) {
            $out = @(& $exe stay_zq8 "$key\busy" -k 2>&1 | ForEach-Object { "$_" })
            if (@($out -like '*stay_zq8*').Count -ne 300) { $missed++ }
            if ($out -match 'not readable') { $gone++ }
        }
        foreach ($i in 1..20) {
            $lines = @(& $exe come "$key\busy" 2>$null)
            if (@($lines | Sort-Object -Unique).Count -ne $lines.Count) { $twice++ }
        }
    } finally { # also after Ctrl+C, or the key can't be deleted
        $flag.stop = $true
        [void]$changer.EndInvoke($job)
        $changer.Dispose()
        $busy.Close()
    }
    Test-That 'finds everything in a key that is changing' ($missed -eq 0)
    if ($missed) { "      $missed of 60 searches missed a key" }
    Test-That 'lists nothing twice in a key that is changing' ($twice -eq 0)
    if ($twice) { "      $twice of 20 searches listed something twice" }
    Test-That 'a key that has just been deleted is not "not readable"' ($gone -eq 0)
    Remove-Item "$ps\busy" -Recurse

    # the values in front of those it looks for are deleted one by one
    $missed = 0
    foreach ($round in 1..5) {
        $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Software\winreggrab_test\going')
        foreach ($i in 1..4000) { $k.SetValue("go$i", 1) }
        foreach ($i in 1..300) { $k.SetValue("stay_zq8_$i", 1) }
        $deleter = [PowerShell]::Create().AddScript({ param($k) foreach ($i in 1..4000) { $k.DeleteValue("go$i") } }).AddArgument($k)
        $job = $deleter.BeginInvoke()
        try { if (@(& $exe stay_zq8 "$key\going" -v 2>$null).Count -ne 301) { $missed++ } }
        finally { [void]$deleter.EndInvoke($job); $deleter.Dispose(); $k.Close() }
        Remove-Item "$ps\going" -Recurse
    }
    Test-That 'finds every value while others are deleted' ($missed -eq 0)

    # RegCreateKeyEx allows 255 letters, NtCreateKey 256
    Add-Type -Namespace Winreggrab -Name Native -MemberDefinition @'
[StructLayout(LayoutKind.Sequential)] public struct Text { public ushort Length, Max; public IntPtr Buffer; }
[StructLayout(LayoutKind.Sequential)] public struct Attributes { public int Length; public IntPtr Root, Name; public uint Flags; public IntPtr Security, Quality; }
[DllImport("ntdll.dll")] static extern int NtCreateKey(out IntPtr key, uint access, ref Attributes a, int index, IntPtr cls, int options, IntPtr result);
[DllImport("ntdll.dll")] static extern int NtClose(IntPtr key);
public static int Create(IntPtr parent, string name) {
    Text t = new Text(); t.Length = t.Max = (ushort)(name.Length * 2); t.Buffer = Marshal.StringToHGlobalUni(name);
    IntPtr p = Marshal.AllocHGlobal(Marshal.SizeOf(t)); Marshal.StructureToPtr(t, p, false);
    Attributes a = new Attributes(); a.Length = Marshal.SizeOf(a); a.Root = parent; a.Name = p; a.Flags = 0x40;
    IntPtr key; int e = NtCreateKey(out key, 0xF003F, ref a, 0, IntPtr.Zero, 0, IntPtr.Zero);
    if (e == 0) NtClose(key);
    Marshal.FreeHGlobal(p); Marshal.FreeHGlobal(t.Buffer);
    return e;
}
'@
    New-Item "$ps\names\zz_after" -Force | Out-Null
    Set-ItemProperty "$ps\names\zz_after" 'zq9' 'x'
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\winreggrab_test\names', $true)
    $made = [Winreggrab.Native]::Create($k.Handle.DangerousGetHandle(), 'm' * 256)
    $k.Close()
    $list = (& $exe zq9 "$key\names" 2>$null) -join "`n"
    Test-That 'a key name of 256 letters does not hide the next keys' ($made -eq 0 -and $list.Contains('zq9 = x'))
    cmd /c "reg delete $key\names /f >nul 2>&1"

    # a key that nobody may read; the owner can still change that back
    $open = { [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\winreggrab_test\other', 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions') }
    $everyone = [Security.Principal.SecurityIdentifier]'S-1-1-0'
    $closed = Join-Path $dir 'closed.reg'
    function Test-Denied($right, $run) {
        $rule = [Security.AccessControl.RegistryAccessRule]::new($everyone, $right, 'Deny')
        $k = & $open
        $acl = $k.GetAccessControl('Access'); $acl.AddAccessRule($rule); $k.SetAccessControl($acl); $k.Close()
        try { & $run }
        finally {
            $k = & $open
            $acl = $k.GetAccessControl('Access'); [void]$acl.RemoveAccessRule($rule); $k.SetAccessControl($acl); $k.Close()
        }
    }
    Test-Denied 'QueryValues' {
        $list = (& $exe x567 -u $key 2>&1) -join "`n"
        Test-That '-u names keys that cannot be read' ($list -match '1 key not readable' -and $list -match 'winreggrab_test\\other')
        $list = (& $exe other -k -e $key 2>$null) -join "`n"
        Test-That 'finds the name of a key that cannot be read' ($LASTEXITCODE -eq 0 -and $list -match 'winreggrab_test\\other')
        & $exe other -k -e $key -o $closed *> $null
        Test-That 'but cannot save it: exit 2, no file' ($LASTEXITCODE -eq 2 -and -not (Test-Path $closed))
    }
    Test-Denied 'Notify' {
        & $exe 'x 567' -d $key *> $null
        Test-That 'reads a key that only allows reading' ($LASTEXITCODE -eq 0)
    }

    # only in a window opened as administrator
    if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $private = Join-Path $dir 'private.reg'
        & $exe x567 $key -a -o $private *> $null
        $sddl = (Get-Acl $private).GetSecurityDescriptorSddlForm('Access')
        Test-That '-a: other users cannot read the file' ($sddl.StartsWith('D:P') -and [regex]::Matches($sddl, '\(').Count -le 3 -and $sddl -notmatch ';;;(BU|WD|AU)\)')
    } else {
        "skip  -a: other users cannot read the file (needs administrator)"
    }

    # closed in the middle of a search
    $cut = Join-Path $dir 'cut.reg'
    $p = Start-Process $exe "x567 -o `"$cut`"" -PassThru -WindowStyle Hidden
    try { Start-Sleep -Milliseconds 1500 }
    finally { # also after Ctrl+C, which doesn't reach a hidden program
        $running = -not $p.HasExited
        if ($running) { $p.Kill() }
        $p.WaitForExit()
    }
    Test-That 'closed during a search: no half file' ($running -and -not (Test-Path $cut))

    # the first match must come in the first half of the search
    $shown = Join-Path $dir 'shown.txt'
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process $exe 'Version -v -t' -PassThru -WindowStyle Hidden -RedirectStandardOutput $shown -RedirectStandardError (Join-Path $dir 'shown_err.txt')
    $first = $null
    try {
        while (-not $p.HasExited -and ($null -eq $first -or $clock.ElapsedMilliseconds -le 2 * $first)) {
            if ($null -eq $first -and (Test-Path $shown)) {
                $f = [IO.File]::Open($shown, 'Open', 'Read', 'ReadWrite')
                if ($f.Length) { $first = $clock.ElapsedMilliseconds }
                $f.Close()
            }
            Start-Sleep -Milliseconds 10
        }
    } finally {
        $running = -not $p.HasExited
        if ($running) { $p.Kill() }
        $p.WaitForExit()
    }
    Test-That 'shows matches during the search' ($null -ne $first -and $running)
    "      first match after $first ms"

    # close the pipe after one line, like q in more. All matches are at the start, in HKLM\HARDWARE
    $info = [Diagnostics.ProcessStartInfo]::new($exe, '~MHz -v -e')
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($info)
    [void]$p.StandardOutput.ReadLine()
    $p.StandardOutput.Close()
    $said = $p.StandardError.ReadToEndAsync()
    $ended = $p.WaitForExit(120000)
    if (-not $ended) { $p.Kill(); $p.WaitForExit() }
    Test-That 'stops when the reader closes the pipe' ($ended -and $p.ExitCode -eq 0 -and -not $said.Result.Contains(' not readable'))
    $info.Arguments = 'no_such_text_9f3a HKCU\Software'
    $p = [Diagnostics.Process]::Start($info)
    $p.StandardOutput.Close()
    $said = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    Test-That 'but not before it has found something' ($p.ExitCode -eq 1 -and $said.Contains('Nothing found.'))

    Remove-Item "$ps\other" -Recurse
    $before = (Get-Dump $ps) -join "`n"
    Remove-Item $ps -Recurse
    cmd /c "reg import `"$all`" >nul 2>&1"
    Test-That 'import succeeds' ($LASTEXITCODE -eq 0)
    $after = (Get-Dump $ps) -join "`n"
    Test-That 'every value is back unchanged' ($before -ceq $after)
    if ($before -cne $after) { '--- before'; $before; '--- after'; $after }

    # regedit has its own parser
    Remove-Item $ps -Recurse
    $layer = $env:__COMPAT_LAYER
    $env:__COMPAT_LAYER = 'RunAsInvoker' # no administrator prompt
    try { Start-Process regedit "/s `"$all`"" -Wait }
    finally { $env:__COMPAT_LAYER = $layer }
    $after = if (Test-Path $ps) { (Get-Dump $ps) -join "`n" }
    Test-That 'the same with regedit' ($before -ceq $after)
} catch {
    Test-That "runs to the end: $_" $false
} finally {
    if (Test-Path $ps) { Remove-Item $ps -Recurse }
    Remove-Item $dir -Recurse
}
if ($script:failed) { "$($script:failed) failed"; exit 1 }
'all passed'
