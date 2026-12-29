# winreggrab

Regedit's search stops at every match and makes you press F3 for the next
one. This one searches the whole registry in one go, shows everything it
found, and can save it all to a .reg file. Double-click that file later and
the values are back.

Period: 2026-12-26 .. now


## Files

    winreggrab.exe    the program, nothing to install
    winreggrab.cpp    the source, C++17
    build.bat         builds it with MinGW-w64 (set GCC_DIR if needed)
    test.ps1          tests it on a throwaway key
    LICENSE           MIT


## Use

    winreggrab x567                  show matches
    winreggrab x567 -s               save them too
    winreggrab x567 -o my.reg        save to this file
    winreggrab x567 -o my.txt        save as a readable list
    winreggrab "x567 23"             text with a space
    winreggrab x567 HKCU\Software    search one key
    winreggrab x567 -x HKCR\CLSID    skip a key

Or double-click winreggrab.exe, type the text, and answer y if you want to
save what it found.

It looks in key names, value names and data. To look in only some of them
(-v -d and -vd are the same):

    -k    key names
    -v    value names
    -d    data

What you type, and what it finds:

    x567       x567, my_x567_ip, X567
    x567*      x567, x567_ip
    *x567      x567, my_x567
    x567?      x5678
    x567 -e    x567, X567
    x567 -c    x567, my_x567, not X567

The rest:

    -t    skip binary data
    -u    list the keys it can't read
    -a    read protected keys too (run it as administrator)

For scripts, the exit code is 0 if it found something, 1 if not, 2 if
something went wrong.


## Good to know

It only reads the registry, and it won't overwrite a file that is already
there.

If the name of a key matches, the whole key is saved with everything below
it. If only a value matches, just that value is saved.

With * or ? or -e the text has to fit the whole name or the whole data, so
x567* won't find C:\Tools\x567. Plain x567 will.

Numbers have to match whole as well: 8080 and 0x1f90 find the same value, 80
doesn't. A text with a backslash, like Software\Dell, is also compared with
the paths of keys.


## Before you import a .reg file

Read it first. Importing overwrites the values you have now. It doesn't
remove values that were added since, and it doesn't bring back permissions.

A full search saves your own settings under HKEY_USERS\S-1-5-..., which only
fits this PC. If the file is for another PC, search HKCU instead. Settings of
other users are found only while they are signed in.

Look through the file before you give it to anyone. It can hold personal
data, and with -a even passwords. A file saved with -a can only be opened by
you and by administrators (on NTFS drives). That doesn't cover a list you
redirect with >, so use -o there.


## History

2026-12-29  2.2.1: finds non-English text stored as UTF-8 in binary data.
            -o takes only .reg and .txt files. No longer misses values in a
            key that changes while it is read.
2026-12-29  2.2.0: shows and saves matches during the search where it can,
            still in registry order. Stops at once if saving fails.
2026-12-27  2.1.3: files saved with -a are closed to other users.
2026-12-27  2.1.2: clearer help and messages. More fixes for -x, one for -c,
            and a crash on keys with a hidden zero in the name.
2026-12-27  2.1.1: fixes for -x and for the save question.
2026-12-27  2.1.0: smaller. Only short options, shorter text.
2026-12-27  2.0.1: finds numbers, saves lists.
2026-12-26  2.0.0: new name, was winregrp. New options.
2026-12-26  First version.
