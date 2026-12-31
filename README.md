# winreggrab

Searches the whole Windows registry and lists all matches, so you don't have
to press F3 for each one like in Regedit. It can save them to a .reg file.
Double-click that file to put the values back.

![A search for x567 in HKCU\Software: 4 values in 3 keys, saved to a .reg file](docs/search.png)

Period: 2026-12-26 .. 2026-12-31


## Files

    winreggrab.exe    the program, nothing to install
    winreggrab.cpp    the source, C++17
    build.bat         builds it with MinGW-w64 (set GCC_DIR if needed)
    test.ps1          tests it on a throwaway key
    LICENSE           MIT
    docs\             the pictures on this page


## Virus scan

VirusTotal, 2026-12-31: 0 of 68 scanners warn about winreggrab.exe 2.3.0.
https://www.virustotal.com/gui/file/29b74f8fe680eadd8b92549affe14a82d6ad44cb121bca6119a3aa8b2425d0e2

![The VirusTotal result for winreggrab.exe: 0 of 68, no security vendors flagged this file as malicious](docs/virustotal.png)

The labels "detect-debug-environment" and "obfuscated" come from library code
that MinGW adds to the exe, not from winreggrab.cpp.


## Use

    winreggrab x567                  show matches
    winreggrab x567 -s               save them too
    winreggrab x567 -o my.reg        save to this file
    winreggrab x567 -o my.txt        save as a readable list
    winreggrab "x567 23"             text with a space
    winreggrab x567 HKCU\Software    search one key
    winreggrab x567 -x HKCR\CLSID    skip a key

Or double-click winreggrab.exe, type the text, and answer y if you want to
save what it found. Here it looks for a Windows setting:

![The window after a double-click: WaitToKillServiceTimeout typed in, one value found, y typed to save it](docs/double_click.png)

It looks in key names, value names and data. To look in only some of them
(-v -d and -vd are the same):

    -k    key names
    -v    value names
    -d    data

Examples of what it finds:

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


## Common uses

See what a removed program left behind, and save it before you delete it in
Regedit:

![A search for "old player" finds its own key and another key that still points to it](docs/leftovers.png)

Find a number, here a port. With -e it has to be the whole name or data:

![A search for 8080 finds Port = 0x1f90 (8080) and ProxyPort = 8080](docs/number.png)

Read a saved file before you import it. This is what one looks like:

![The file my.reg: three keys with their values](docs/saved_file.png)


## Notes

It only reads the registry, never goes online, and won't overwrite a file
that is already there.

If the name of a key matches, the whole key is saved with everything below
it. If only a value matches, just that value is saved.

With * or ? or -e the text has to fit the whole name or the whole data, so
x567* won't find C:\Tools\x567. Plain x567 will.

Numbers have to match whole as well: 8080 and 0x1f90 find the same value, 80
doesn't. A text with a backslash, like Software\Dell, is also compared with
the paths of keys.


## Before you import a .reg file

Read it first, importing overwrites the values you have now. Values added
since then stay, and permissions are not restored.

A full search saves your own settings under HKEY_USERS\S-1-5-..., which only
fits this PC. If the file is for another PC, search HKCU instead. Settings of
other users are found only while they are signed in.

Check the file before you share it. It can contain personal data, and with -a
also passwords. A file saved with -a can only be opened by you and by
administrators (NTFS drives only). A list redirected with > is not protected,
use -o for that.


## History

2026-12-31  2.3.0: finds text behind a second link and the names of keys it
            can't read. With -e, * or ? a text in binary data no longer
            counts letter by letter. Fixes for -x, -o and HKCR.
2026-12-29  2.2.1: finds UTF-8 text in binary data. -o only takes .reg and
            .txt. Fixes for keys that change during the search.
2026-12-29  2.2.0: shows matches during the search. Not released.
2026-12-27  2.1.3: files saved with -a are closed to other users.
2026-12-27  2.1.2: clearer help and messages. More fixes for -x, one for -c,
            and a crash on keys with a hidden zero in the name.
2026-12-27  2.1.1: fixes for -x and for the save question.
2026-12-27  2.1.0: smaller. Only short options, shorter text.
2026-12-27  2.0.1: finds numbers, saves lists.
2026-12-26  2.0.0: new name, was winregrp. New options.
2026-12-26  First version.
