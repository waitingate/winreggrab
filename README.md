# winreggrab

Searches the Windows registry and saves what you find to a .reg file.
Double-click that file to put the values back.

Period: 2026-12-26 .. now


## Files

    winreggrab.exe    the program, nothing to install
    winreggrab.cpp    the source, C++17
    build.bat         builds it with MinGW-w64 (set GCC_DIR if needed)
    test.ps1          tests it on a throwaway key


## Use

    winreggrab x567                  show matches
    winreggrab x567 -s               save them too
    winreggrab x567 -o my.reg        save to this file
    winreggrab x567 -o my.txt        save as a readable list
    winreggrab "x567 23"             text with a space
    winreggrab x567 HKCU\Software    search one key
    winreggrab x567 -x HKCR\CLSID    skip a key

Where to look. Combine them as you like: -v -d or -vd. Default is all three.

    -k    key names
    -v    value names
    -d    data

What matches:

    x567       x567, my_x567_ip, X567
    x567*      x567, x567_ip
    *x567      x567, my_x567
    x567?      x5678
    x567 -e    x567, X567
    x567 -c    x567, my_x567, not X567

    -t    skip binary data
    -u    list the keys it can't read
    -a    read protected keys, as administrator. They can hold passwords.

Or double-click it, type the text, and answer y to save.

Exit code: 0 found, 1 nothing found, 2 error.


## Details

    - A matching key is saved whole, with its subkeys. A matching value is
      saved alone.
    - * ? and -e look at the whole name or data. x567* won't find
      C:\Tools\x567.
    - Numbers match whole: 8080 or 0x1f90, not 80.
    - A text with a backslash, like Software\Dell, also finds key paths.
    - It never changes the registry, and never overwrites a file.


## Before you import

    - Read the .reg file first. It overwrites current values.
    - It doesn't delete values added later, or restore permissions.
    - Settings of the current user are saved under HKEY_USERS\S-1-5-...,
      for this PC only. Search HKCU to get a file for another PC.
    - Settings of other users are only there while they are signed in.
    - The file can hold personal data. Don't publish it.


## History

2026-12-27  2.1.1: fixes for -x and for the save question.
2026-12-27  2.1.0: smaller. Only short options, shorter text.
2026-12-27  2.0.1: finds numbers, saves lists.
2026-12-26  2.0.0: new name, was winregrp. New options.
2026-12-26  First version.
