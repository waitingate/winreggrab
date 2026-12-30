// winreggrab - search the Windows registry, save matches to a .reg file.
// Never writes to the registry.

#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <sddl.h>
#include <winternl.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cwchar>
#include <exception>
#include <memory>
#include <new>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

// Stops MinGW from turning x567* into file names.
extern "C" int _dowildcard;
int _dowildcard = 0;

extern "C" NTSTATUS NTAPI NtQueryKey(HANDLE, int, void*, ULONG, ULONG*); // not in winternl.h

namespace {

using std::to_wstring;
using std::wstring;
using Number = unsigned long long;

const wchar_t kVersion[] = L"winreggrab 2.3.0\n";

const wchar_t kHelp[] =
    L"winreggrab TEXT [KEY] [options]\n"
    L"\n"
    L"  winreggrab x567                  show matches\n"
    L"  winreggrab x567 -s               save them too\n"
    L"  winreggrab \"x567 23\"             text with a space\n"
    L"  winreggrab x567*                 starts with x567 (* any text, ? one letter)\n"
    L"  winreggrab x567 HKCU\\Software    search one key\n"
    L"\n"
    L"Where to look (everywhere, if you don't say):\n"
    L"  -k       key names\n"
    L"  -v       value names\n"
    L"  -d       data\n"
    L"  -t       not in binary data\n"
    L"  -x KEY   not in this key\n"
    L"  -a       protected keys too (run it as administrator)\n"
    L"\n"
    L"How to compare:\n"
    L"  -e       the whole name or data, exactly\n"
    L"  -c       upper and lower case are different\n"
    L"\n"
    L"What to do with it:\n"
    L"  -s       save to a .reg file in this folder\n"
    L"  -o FILE  save to FILE: name.reg, or name.txt for a plain list\n"
    L"  -u       show which keys couldn't be read\n";

enum ExitCode { kFound = 0, kNothing = 1, kFailed = 2 };

struct Error {
    wstring text;
};

// ---- text ----

wstring upper(wstring s) {
    if (!s.empty()) CharUpperBuffW(&s[0], static_cast<DWORD>(s.size()));
    return s;
}

bool hasControl(const wstring& s) {
    return std::any_of(s.begin(), s.end(), [](wchar_t c) { return c < 32; });
}

wstring printable(wstring s) {
    for (wchar_t& c : s)
        if (c < 32 || (c >= 0x7F && c < 0xA0)) c = L' ';
    return s;
}

wstring joinPath(const wstring& a, const wstring& b) {
    return a.empty() ? b : b.empty() ? a : a + L"\\" + b;
}

// Is path the key top, or below it? Both in upper case.
bool isInside(const wstring& path, const wstring& top) {
    return path.compare(0, top.size(), top) == 0 &&
           (path.size() == top.size() || path[top.size()] == L'\\');
}

template <class... Args>
wstring format(const wchar_t* pattern, Args... args) {
    wchar_t buf[64];
    swprintf(buf, 64, pattern, args...);
    return buf;
}

wstring hex(Number n) { return format(L"0x%llx", n); }

wstring count(size_t n, const wchar_t* what) {
    return to_wstring(n) + L" " + what + (n == 1 ? L"" : L"s");
}

// ---- output ----

bool isConsole(DWORD stream) {
    DWORD mode;
    return GetConsoleMode(GetStdHandle(stream), &mode);
}

bool writeBytes(HANDLE file, const void* data, size_t size) {
    const char* p = static_cast<const char*>(data);
    while (size) {
        DWORD done = 0;
        const DWORD n = static_cast<DWORD>(std::min<size_t>(size, 1 << 24));
        if (!WriteFile(file, p, n, &done, nullptr) || !done) return false;
        p += done;
        size -= done;
    }
    return true;
}

// Unicode to a console, UTF-8 to anything else.
bool writeText(HANDLE out, const wstring& s, bool console) {
    const size_t kPiece = 8000;
    char utf8[kPiece * 3];
    for (size_t i = 0, n; i < s.size(); i += n) {
        n = std::min(kPiece, s.size() - i);
        if (n > 1 && IS_HIGH_SURROGATE(s[i + n - 1])) --n; // don't split a pair
        const int length = static_cast<int>(n);
        DWORD done;
        if (console) {
            WriteConsoleW(out, &s[i], static_cast<DWORD>(n), &done, nullptr);
            continue;
        }
        const int size = WideCharToMultiByte(CP_UTF8, 0, &s[i], length, utf8, sizeof utf8,
                                             nullptr, nullptr);
        if (!writeBytes(out, utf8, static_cast<size_t>(size))) return false;
    }
    return true;
}

// Has the reader closed the pipe? An empty write would tell too, but it can disturb the reader.
bool isPipeClosed(HANDLE pipe) {
    IO_STATUS_BLOCK status;
    ULONG info[10]; // FILE_PIPE_LOCAL_INFORMATION
    return !NtQueryInformationFile(pipe, &status, info, sizeof info, FilePipeLocalInformation) &&
           info[8] == 4; // closing
}

// The list goes to stdout, the rest to stderr.
bool print(const wstring& s, DWORD stream = STD_ERROR_HANDLE) {
    return writeText(GetStdHandle(stream), s, isConsole(stream));
}

wstring readLine() {
    const HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    wchar_t buf[512];
    wstring line;
    // a long line comes in pieces, the rest would answer the next question
    for (DWORD n = 0; ReadConsoleW(in, buf, 512, &n, nullptr) && n;) {
        line.append(buf, n);
        if (n < 512 || line.back() == L'\n') break;
    }
    while (!line.empty() && (line.back() == L'\r' || line.back() == L'\n')) line.pop_back();
    return line;
}

// Drops earlier key presses: an Enter during the search is no answer.
wstring ask(const wchar_t* question) {
    FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE));
    print(question);
    return readLine();
}

// ---- registry ----

bool backupRight = false; // -a

void enableBackupRight() {
    HANDLE token;
    bool ok = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &token)) {
        TOKEN_PRIVILEGES p = {};
        p.PrivilegeCount = 1;
        p.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // AdjustTokenPrivileges returns true even if it did nothing
        ok = LookupPrivilegeValueW(nullptr, L"SeBackupPrivilege", &p.Privileges[0].Luid) &&
             AdjustTokenPrivileges(token, FALSE, &p, 0, nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
        CloseHandle(token);
    }
    if (!ok) throw Error{L"-a only works in a window opened as administrator."};
    backupRight = true;
}

class RegKey {
public:
    RegKey() = default;
    ~RegKey() { close(); }
    RegKey(const RegKey&) = delete;
    RegKey& operator=(const RegKey&) = delete;

    LSTATUS open(HKEY parent, const wstring& path, DWORD options = 0) {
        close();
        // Windows would cut the path at the zero and open another key
        if (path.find(L'\0') != wstring::npos) return ERROR_INVALID_NAME;
        // KEY_READ asks for more than that, and some keys refuse it
        const REGSAM access = KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY;
        LSTATUS e = RegOpenKeyExW(parent, path.c_str(), options, access, &handle_);
        if (e == ERROR_ACCESS_DENIED && backupRight)
            e = RegOpenKeyExW(parent, path.c_str(), options | REG_OPTION_BACKUP_RESTORE, access,
                              &handle_);
        if (e) handle_ = nullptr;
        return e;
    }

    HKEY get() const { return handle_; }

    // Needs REG_OPTION_OPEN_LINK.
    bool isLink() const {
        DWORD type = 0;
        return !RegQueryValueExW(handle_, L"SymbolicLinkValue", nullptr, &type, nullptr,
                                 nullptr) &&
               type == REG_LINK;
    }

    // The path in HKLM or HKU, the same for all names of the key. Empty if Windows doesn't tell.
    wstring realPath() const {
        struct Name {
            ULONG size;
            wchar_t text[32767];
        };
        const auto name = std::make_unique<Name>(); // too big for the stack
        ULONG size;
        if (NtQueryKey(handle_, 3, name.get(), sizeof(Name), &size)) return L"";
        const wstring path(name->text, name->size / 2);
        const wstring machine = L"\\REGISTRY\\MACHINE", users = L"\\REGISTRY\\USER";
        if (isInside(path, machine)) return L"HKEY_LOCAL_MACHINE" + path.substr(machine.size());
        if (isInside(path, users)) return L"HKEY_USERS" + path.substr(users.size());
        return L"";
    }

private:
    void close() {
        if (handle_) RegCloseKey(handle_);
        handle_ = nullptr;
    }
    HKEY handle_ = nullptr;
};

struct Root {
    HKEY handle;
    const wchar_t* shortName;
    const wchar_t* longName;
};

const Root kRoots[] = {
    {HKEY_LOCAL_MACHINE, L"HKLM", L"HKEY_LOCAL_MACHINE"},
    {HKEY_USERS, L"HKU", L"HKEY_USERS"},
    {HKEY_CURRENT_USER, L"HKCU", L"HKEY_CURRENT_USER"},
    {HKEY_CLASSES_ROOT, L"HKCR", L"HKEY_CLASSES_ROOT"},
    {HKEY_CURRENT_CONFIG, L"HKCC", L"HKEY_CURRENT_CONFIG"},
};

struct Node {
    const Root* root = nullptr;
    wstring path;
    bool whole = false; // a key name matched: take everything
    // When searching one key: its path without links, and where the links on the way here lead
    wstring real = L"";
    std::vector<wstring> followed = {};

    wstring fullPath() const { return joinPath(root->longName, path); }
    // Shows HKLM\SOFTWARE\Classes and HKCU\Software\Classes as one.
    bool inHkcr() const { return root->handle == HKEY_CLASSES_ROOT; }

    LSTATUS open(RegKey& key) const {
        const LSTATUS e = key.open(root->handle, path);
        const size_t slash = path.rfind(L'\\');
        if (e != ERROR_FILE_NOT_FOUND || !inHkcr() || slash == wstring::npos) return e;
        // HKCR\WOW6432Node\AppID is a link. What only HKCU has in there is found from the key
        // above it, but not by the whole path
        Node above = *this;
        above.path.resize(slash);
        RegKey parent;
        const LSTATUS error = above.open(parent);
        return error ? error : key.open(parent.get(), path.substr(slash + 1));
    }
};

// It was there a moment ago, another program has deleted it.
bool isGone(LSTATUS e) { return e == ERROR_FILE_NOT_FOUND || e == ERROR_KEY_DELETED; }

// Takes HKCU\Software, HKCU:\Software and Computer\HKEY_CURRENT_USER\Software.
bool parseKey(wstring key, Node& node) {
    // Windows opens HKCU\\Software too, but the path would match nothing
    key.erase(std::unique(key.begin(), key.end(),
                          [](wchar_t a, wchar_t b) { return a == L'\\' && b == L'\\'; }),
              key.end());
    if (upper(key.substr(0, 9)) == L"COMPUTER\\") key.erase(0, 9);
    while (!key.empty() && key.back() == L'\\') key.pop_back();
    const size_t slash = std::min(key.find(L'\\'), key.size());
    wstring name = upper(key.substr(0, slash));
    if (!name.empty() && name.back() == L':') name.pop_back();
    for (const Root& root : kRoots)
        if (name == root.shortName || name == root.longName) {
            node.root = &root;
            node.path = slash < key.size() ? key.substr(slash + 1) : L"";
            return true;
        }
    // Regedit has the word for Computer in its own language
    return upper(key.substr(slash)).find(L"\\HKEY_") == 0 && parseKey(key.substr(slash + 1), node);
}

// Subkeys and values are read by index. If another program adds or deletes one, the indexes shift
// and an entry can be skipped or read twice. So a changed key is read again, at most 5 rounds, and
// use() is called for new names only. Each round also goes back from the last index to the first,
// where a deleted entry can't hide another one. Windows doesn't tell of every change in HKCR, so
// there it stops when it finds nothing new. read(index) puts the name of an entry into name.
template <class Read, class Use>
LSTATUS forEachName(HKEY key, bool inHkcr, const wstring& name, Read read, Use use) {
    std::unordered_set<wstring> seen;
    const auto readNew = [&](DWORD index) {
        const LSTATUS e = read(index);
        if (!e && seen.insert(name).second) use();
        return e;
    };
    for (int round = 0; round < 5; ++round) {
        FILETIME began, written = {};
        GetSystemTimeAsFileTime(&began);
        DWORD i = 0;
        LSTATUS e;
        while (!(e = readNew(i))) ++i;
        if (e != ERROR_NO_MORE_ITEMS) return e;
        if (seen.empty()) break;
        RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, &written);
        if (!inHkcr && CompareFileTime(&written, &began) < 0) break;
        const size_t before = seen.size();
        while (i) readNew(--i);
        if (inHkcr && seen.size() == before) break;
    }
    return ERROR_SUCCESS;
}

// Those it could read, if there is an error.
std::vector<wstring> subkeyNames(HKEY key, bool inHkcr = false, LSTATUS* error = nullptr) {
    std::vector<wstring> names;
    wstring name;
    const auto read = [&](DWORD index) {
        wchar_t buf[257]; // the documented limit is 255, NtCreateKey allows 256
        DWORD length = 257;
        const LSTATUS e =
            RegEnumKeyExW(key, index, buf, &length, nullptr, nullptr, nullptr, nullptr);
        if (!e) name.assign(buf, length);
        return e;
    };
    const LSTATUS e = forEachName(key, inHkcr, name, read, [&] { names.push_back(name); });
    if (error) *error = e;
    return names;
}

// The path with its letters as the registry has them.
wstring storedPath(HKEY root, const wstring& path) {
    wstring stored;
    for (size_t i = 0, end; i < path.size(); i = end + 1) {
        end = std::min(path.find(L'\\', i), path.size());
        wstring name = path.substr(i, end - i);
        RegKey parent;
        if (!parent.open(root, stored))
            for (const wstring& other : subkeyNames(parent.get()))
                if (upper(other) == upper(name)) {
                    name = other;
                    break;
                }
        stored = joinPath(stored, name);
    }
    return stored;
}

// What CurrentControlSet points to, such as CONTROLSET001.
wstring currentControlSet() {
    DWORD number = 0, size = sizeof number;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\Select", L"Current", RRF_RT_REG_DWORD, nullptr,
                     &number, &size))
        return L"";
    return format(L"CONTROLSET%03lu", number);
}

// S-1-5-...
wstring currentUserSid() {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return L"";
    alignas(TOKEN_USER) BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size;
    wchar_t* text = nullptr;
    wstring sid;
    if (GetTokenInformation(token, TokenUser, buf, sizeof buf, &size) &&
        ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buf)->User.Sid, &text)) {
        sid = text;
        LocalFree(text);
    }
    CloseHandle(token);
    return sid;
}

// Keys to skip. A key can have two names, so compare under one.
class Excluded {
public:
    // inHkcr: the search is in HKEY_CLASSES_ROOT.
    explicit Excluded(bool inHkcr) : renames_(makeRenames(inHkcr)) {}

    void add(const Node& node) {
        const wstring full = upper(node.fullPath());
        const wstring key = oneName(full);
        keys_.push_back(key);
        if (!node.real.empty()) keys_.push_back(oneName(upper(node.real)));
        // a key below this one can have its other name outside: HKCU\Software\Classes
        for (const auto& [from, to] : renames_)
            if (isInside(from, key)) keys_.push_back(to);
        if (!node.inHkcr()) return;
        // HKCR shows these two as one
        const wstring rest = full.substr(wcslen(node.root->longName));
        keys_.push_back(L"HKEY_LOCAL_MACHINE\\SOFTWARE\\CLASSES" + rest);
        keys_.push_back(user_ + L"_CLASSES" + rest);
    }

    bool contains(const Node& node) const {
        if (keys_.empty()) return false;
        return contains(node.fullPath()) || (!node.real.empty() && contains(node.real));
    }

    // Takes a full path in upper case.
    wstring oneName(wstring path) const {
        for (const auto& [from, to] : renames_)
            if (isInside(path, from)) path = to + path.substr(from.size());
        return path;
    }

private:
    using Renames = std::vector<std::pair<wstring, wstring>>;

    bool contains(const wstring& fullPath) const {
        const wstring path = oneName(upper(fullPath));
        return std::any_of(keys_.begin(), keys_.end(),
                           [&](const wstring& key) { return isInside(path, key); });
    }

    // In this order: a later one can apply to the result of an earlier one.
    Renames makeRenames(bool inHkcr) const {
        const wstring system = L"HKEY_LOCAL_MACHINE\\SYSTEM\\";
        const wstring profiles = system + L"CURRENTCONTROLSET\\HARDWARE PROFILES\\";
        Renames renames = {{L"HKEY_CURRENT_USER", user_}};
        const wstring classes = L"_CLASSES"; // every signed-in user has such a key
        for (const wstring& name : subkeyNames(HKEY_USERS)) {
            const wstring key = L"HKEY_USERS\\" + upper(name);
            if (key.size() <= classes.size()) continue;
            const size_t end = key.size() - classes.size();
            if (key.compare(end, classes.size(), classes) == 0)
                renames.push_back({key.substr(0, end) + L"\\SOFTWARE\\CLASSES", key});
        }
        renames.insert(renames.end(), {
            {L"HKEY_USERS\\S-1-5-18", L"HKEY_USERS\\.DEFAULT"},
            {system + currentControlSet(), system + L"CURRENTCONTROLSET"},
            {L"HKEY_CURRENT_CONFIG", profiles + L"CURRENT"},
            {profiles + L"0001", profiles + L"CURRENT"}, // the only one since Windows 7
            {L"HKEY_LOCAL_MACHINE\\SOFTWARE\\WOW6432NODE\\CLASSES",
             L"HKEY_LOCAL_MACHINE\\SOFTWARE\\CLASSES\\WOW6432NODE"},
        });
        if (inHkcr) { // so that a link and its target have the same name there
            renames.push_back({L"HKEY_LOCAL_MACHINE\\SOFTWARE\\CLASSES", L"HKEY_CLASSES_ROOT"});
            renames.push_back({user_ + classes, L"HKEY_CLASSES_ROOT"});
        }
        return renames;
    }

    std::vector<wstring> keys_;
    const wstring user_ = L"HKEY_USERS\\" + upper(currentUserSid()); // what HKCU points to
    // Made once, contains() runs for every key. After user_, which it uses.
    const Renames renames_;
};

wstring utf16Text(const BYTE* data, size_t size) {
    wstring s(size / 2, L'\0');
    if (!s.empty()) memcpy(&s[0], data, s.size() * 2);
    return s;
}

struct Value {
    wstring name;
    DWORD type;
    const BYTE* data;
    size_t size;

    bool isText() const { return type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ; }
    bool isNumber() const {
        return size == 4 ? type == REG_DWORD || type == REG_DWORD_BIG_ENDIAN
                         : size == 8 && type == REG_QWORD;
    }
    Number number() const {
        Number n = 0;
        for (size_t i = 0; i < size; ++i)
            n = n << 8 | data[type == REG_DWORD_BIG_ENDIAN ? i : size - 1 - i];
        return n;
    }
    wstring text() const { return utf16Text(data, size); }
};

// ---- matching ----

// * is any text, ? one letter.
bool fitsPattern(const wstring& s, const wstring& pattern) {
    size_t i = 0, p = 0, star = wstring::npos, retry = 0;
    while (i < s.size()) {
        if (p < pattern.size() && pattern[p] == L'*') {
            star = p++;
            retry = i;
        } else if (p < pattern.size() && (pattern[p] == L'?' || pattern[p] == s[i])) {
            // some letters are a pair
            if (pattern[p] == L'?' && i + 1 < s.size() && IS_SURROGATE_PAIR(s[i], s[i + 1])) ++i;
            ++p;
            ++i;
        } else if (star != wstring::npos) { // give the last * one more letter
            p = star + 1;
            i = ++retry;
        } else {
            return false;
        }
    }
    return pattern.find_first_not_of(L'*', p) == wstring::npos;
}

// Reads 8080 or 0x1f90.
bool parseNumber(const wstring& s, Number& n) {
    const bool isHex = upper(s.substr(0, 2)) == L"0X";
    const wstring digits = s.substr(isHex ? 2 : 0);
    if (digits.empty() || digits.find_first_not_of(isHex ? L"0123456789abcdefABCDEF"
                                                         : L"0123456789") != wstring::npos)
        return false;
    errno = 0;
    n = wcstoull(digits.c_str(), nullptr, isHex ? 16 : 10);
    return errno == 0;
}

struct Options {
    wstring text, key, file;
    std::vector<wstring> skip;
    bool keyNames = false, valueNames = false, data = false;
    bool exact = false, matchCase = false, skipBinary = false;
    bool save = false, unreadable = false, protectedKeys = false;
    bool help = false, version = false;
};

class Matcher {
public:
    explicit Matcher(const Options& o)
        : o_(o), needle_(fold(o.text)),
          pattern_(!o.exact && o.text.find_first_of(L"*?") != wstring::npos),
          contains_(!o.exact && !pattern_), isPath_(o.text.find(L'\\') != wstring::npos),
          isNumber_(!pattern_ && parseNumber(o.text, number_)),
          isAscii_(std::all_of(o.text.begin(), o.text.end(), [&](wchar_t c) {
              return c < 128 && !(pattern_ && c == L'?'); // ? can be any letter
          })) {}

    bool key(const Node& node) const {
        if (!o_.keyNames) return false;
        const wstring path = fold(node.fullPath());
        if (!isPath_) return test(path.substr(path.rfind(L'\\') + 1));
        if (test(path)) return true;
        // Software\Dell also fits the end of a path
        for (size_t i = path.find(L'\\'); !contains_ && i != wstring::npos;
             i = path.find(L'\\', i + 1))
            if (test(path.substr(i + 1))) return true;
        return false;
    }

    bool value(const Value& v) const {
        if (o_.valueNames && test(fold(v.name))) return true;
        if (!o_.data) return false;
        if (v.isNumber()) return number(v.number());
        if (v.isText()) return matches(v.text());
        return !o_.skipBinary && bytes(v.data, v.size);
    }

    // Then WOW6432Node\Policies has to be found under this name, although it is a link.
    bool comparesPaths() const { return o_.keyNames && isPath_; }

    // Where the text matches, or npos. Zeros separate the texts of a list.
    size_t find(const wstring& s) const {
        const wstring folded = fold(s);
        if (contains_) return folded.find(needle_);
        for (size_t i = 0;;) {
            const size_t end = std::min(folded.find(L'\0', i), folded.size());
            if (test(folded.substr(i, end - i))) return pattern_ ? folded.find(plainPart(), i) : i;
            i = end + 1;
            if (i >= folded.size()) return wstring::npos;
        }
    }

private:
    wstring fold(const wstring& s) const { return o_.matchCase ? s : upper(s); }

    bool test(const wstring& folded) const {
        if (contains_) return folded.find(needle_) != wstring::npos;
        return pattern_ ? fitsPattern(folded, needle_) : folded == needle_;
    }

    // Whole numbers only: 80 is not in 8080.
    bool number(Number n) const {
        if (isNumber_) return n == number_;
        if (!pattern_) return false;
        const wstring inHex = fold(hex(n));
        // *x64 doesn't look for the x of 0x64
        return test(to_wstring(n)) ||
               (test(inHex) &&
                (needle_.compare(0, 2, inHex, 0, 2) == 0 || test(inHex.substr(2))));
    }

    // The first part of the pattern without * and ?.
    wstring plainPart() const {
        const size_t from = std::min(needle_.find_first_not_of(L"*?"), needle_.size());
        return needle_.substr(from, needle_.find_first_of(L"*?", from) - from);
    }

    bool matches(const wstring& s) const { return find(s) != wstring::npos; }

    // Text in binary data: UTF-16 at an even or odd offset, Latin-1 or UTF-8.
    bool bytes(const BYTE* data, size_t size) const {
        for (size_t start = 0; start < 2 && start < size; ++start)
            if (matches(utf16Text(data + start, size - start))) return true;
        std::vector<BYTE> text(data, data + size);
        // a single byte between zeros is no text of its own, but a letter of UTF-16 text
        for (size_t i = 0; !contains_ && size > 1 && i < size; ++i)
            if ((i == 0 || !text[i - 1]) && (i + 1 == size || !text[i + 1])) text[i] = 0;
        if (matches(wstring(text.begin(), text.end()))) return true;
        if (isAscii_) return false; // same bytes in UTF-8
        const int bytes = static_cast<int>(size);
        const char* utf8 = reinterpret_cast<const char*>(text.data());
        wstring s(size, L'\0'); // always enough
        s.resize(static_cast<size_t>(MultiByteToWideChar(CP_UTF8, 0, utf8, bytes, &s[0], bytes)));
        return matches(s);
    }

    const Options& o_;
    Number number_ = 0;
    wstring needle_;
    bool pattern_, contains_, isPath_, isNumber_, isAscii_;
};

// ---- .reg format ----

const wchar_t kRegHeader[] = L"\xFEFFWindows Registry Editor Version 5.00\r\n\r\n";

wstring quoted(const wstring& s) {
    wstring r = L"\"";
    for (wchar_t c : s) {
        if (c == L'\\' || c == L'"') r += L'\\';
        r += c;
    }
    return r + L"\"";
}

// Data with a line end is written as bytes, but a name can't be.
bool fitsRegFile(const wstring& name) {
    return name.find_first_of(wstring(L"\0\r\n", 3)) == wstring::npos;
}

wstring hexBytes(const Value& v) {
    static const wchar_t kDigits[] = L"0123456789abcdef";
    wstring r;
    r.reserve(v.size * 4);
    for (size_t i = 0; i < v.size; ++i) {
        if (i) r += i % 24 ? L"," : L",\\\r\n  ";
        r += kDigits[v.data[i] >> 4];
        r += kDigits[v.data[i] & 15];
    }
    return r;
}

wstring regData(const Value& v) {
    if (v.type == REG_SZ && v.size && v.size % 2 == 0) {
        wstring s = v.text();
        const bool ended = s.back() == L'\0';
        s.pop_back();
        if (ended && !hasControl(s)) return quoted(s);
    }
    if (v.type == REG_DWORD && v.isNumber()) return format(L"dword:%08llx", v.number());
    return (v.type == REG_BINARY ? L"hex:" : format(L"hex(%lx):", v.type)) + hexBytes(v);
}

// ---- search ----

struct Search {
    Matcher matcher;
    Excluded excluded;
    bool followLinks;
    wstring start; // the key that is searched, if it is one
    bool wantReg;
    bool cutLong; // long data in the list
};

struct Result {
    wstring reg, list;
    size_t values = 0, keys = 0;
    size_t unsavable = 0; // a .reg file can't hold the name
    std::vector<wstring> unreadable;
};

// The part of a long text around the match.
wstring shortened(const wstring& s, const Matcher& matcher) {
    const size_t kMax = 100, kBefore = 30;
    if (s.size() <= kMax) return s;
    const size_t at = matcher.find(s), last = s.size() - kMax;
    const size_t from = at == wstring::npos || at < kMax / 2 ? 0 : std::min(at - kBefore, last);
    return (from ? L"..." : L"") + s.substr(from, kMax) + (from < last ? L"..." : L"");
}

wstring listLine(const Value& v, const Search& search) {
    wstring s;
    if (v.isText()) {
        s = v.text();
        while (!s.empty() && s.back() == L'\0') s.pop_back();
        if (search.cutLong) s = shortened(s, search.matcher);
    } else if (v.isNumber()) {
        s = hex(v.number()) + L" (" + to_wstring(v.number()) + L")";
    } else {
        s = L"(" + count(v.size, L"byte") + L")";
    }
    return L"    " + printable((v.name.empty() ? L"(Default)" : v.name) + L" = " + s) + L"\n";
}

// One per thread. The buffers are members: thread_local crashes in a static MinGW build.
class Scanner {
public:
    // Stops early when stop is set, the result is incomplete then.
    explicit Scanner(const Search& search, const std::atomic<bool>* stop = nullptr)
        : search_(search), stop_(stop) {}

    void scan(const Node& node, bool deep, Result& out) {
        RegKey key;
        if (!isGone(node.open(key))) scan(node, key.get(), deep, out);
    }

    // Links are skipped, a full search finds their targets anyway. CurrentControlSet is the
    // exception: it is searched, its target is not. A search in one key follows the links that lead
    // out of it. visit() gets a null handle if the key can't be opened.
    template <class Visit>
    void forEachChild(const Node& node, HKEY key, Result& out, Visit visit) {
        LSTATUS error;
        const std::vector<wstring> names = subkeyNames(key, node.inHkcr(), &error);
        if (error && !isGone(error)) out.unreadable.push_back(node.fullPath());
        const bool isSystem = upper(node.fullPath()) == L"HKEY_LOCAL_MACHINE\\SYSTEM";
        for (const wstring& name : names) {
            if (stop_ && *stop_) return;
            const wstring upperName = isSystem ? upper(name) : L"";
            if (isSystem && upperName == controlSet_) continue;
            const bool isCurrent = upperName == L"CURRENTCONTROLSET" && !controlSet_.empty();

            Node next = node;
            next.path = joinPath(node.path, name);
            if (!node.real.empty()) next.real = joinPath(node.real, name);
            if (search_.excluded.contains(next)) continue;
            next.whole = node.whole || search_.matcher.key(next);
            RegKey child;
            LSTATUS e = child.open(key, name, REG_OPTION_OPEN_LINK);
            if (!e && child.isLink()) {
                if (!isCurrent && !search_.followLinks) continue;
                e = child.open(key, name);
                if (!e && !isCurrent && !follow(next, child.realPath())) continue;
            }
            if (!isGone(e)) visit(next, child.get());
        }
    }

private:
    // Is there something new behind the link? Not if it leads to a key that is skipped or searched
    // anyway, or back to where it came from.
    bool follow(Node& link, const wstring& target) const {
        link.real = target;
        if (search_.excluded.contains(link)) return false;
        const wstring to = search_.excluded.oneName(upper(target));
        // a key that is taken whole needs all that is in it
        if (!link.whole && !search_.matcher.comparesPaths() && isInside(to, search_.start))
            return false;
        for (const wstring& before : link.followed)
            if (isInside(to, before)) return false;
        link.followed.push_back(to);
        return true;
    }

    // key is null if it can't be opened, but its name can match all the same.
    void scan(const Node& node, HKEY key, bool deep, Result& out) {
        if (!key) {
            out.unreadable.push_back(node.fullPath());
            if (!node.whole) return;
            ++out.keys;
            out.list += printable(node.fullPath()) + L"\n    (not readable)\n";
            return;
        }
        scanValues(node, key, out);
        if (deep)
            forEachChild(node, key, out, [&](const Node& child, HKEY handle) {
                scan(child, handle, true, out);
            });
    }

    void scanValues(const Node& node, HKEY key, Result& out) {
        const bool badPath = !fitsRegFile(node.path);
        wstring reg, list;
        size_t found = 0, bad = 0;
        Value v;
        const auto read = [&](DWORD index) { return readValue(key, index, v); };
        const LSTATUS e = forEachName(key, node.inHkcr(), v.name, read, [&] {
            if (!node.whole && !search_.matcher.value(v)) return;
            ++found;
            list += listLine(v, search_);
            if (badPath || !fitsRegFile(v.name))
                ++bad;
            else if (search_.wantReg)
                reg += (v.name.empty() ? L"@" : quoted(v.name)) + L"=" + regData(v) + L"\r\n";
        });
        const wstring path = node.fullPath();
        if (e && !isGone(e)) out.unreadable.push_back(path);
        if (!found && !node.whole) return;
        ++out.keys;
        out.values += found;
        out.unsavable += badPath && !found ? 1 : bad;
        out.list += printable(path) + L"\n" + list;
        if (search_.wantReg && !badPath && (node.whole || !reg.empty()))
            out.reg += L"[" + path + L"]\r\n" + reg + L"\r\n";
    }

    // v.data is valid until the next call.
    LSTATUS readValue(HKEY key, DWORD index, Value& v) {
        for (;;) {
            DWORD length = static_cast<DWORD>(name_.size()), size = static_cast<DWORD>(data_.size());
            const LSTATUS e = RegEnumValueW(key, index, name_.data(), &length, nullptr, &v.type,
                                            data_.data(), &size);
            if (e == ERROR_MORE_DATA) {
                data_.resize(std::max<size_t>(size, data_.size() * 2));
                continue;
            }
            if (!e) {
                v.name.assign(name_.data(), length);
                v.data = data_.data();
                v.size = size;
            }
            return e;
        }
    }

    const Search& search_;
    const std::atomic<bool>* const stop_;
    const wstring controlSet_ = currentControlSet();
    std::vector<wchar_t> name_ = std::vector<wchar_t>(16384);
    std::vector<BYTE> data_ = std::vector<BYTE>(65536);
};

struct Task {
    Node node;
    bool deep;
    Result result;
};

// Splits the top levels, so the threads can share the big branches.
void plan(Scanner& scanner, const Node& node, HKEY key, int levels, std::vector<Task>& tasks) {
    const size_t mine = tasks.size();
    const bool deep = levels == 0 || !key; // null: the task will try to open it again
    tasks.push_back({node, deep, {}});
    if (deep) return;
    Result problems;
    scanner.forEachChild(node, key, problems, [&](const Node& child, HKEY handle) {
        plan(scanner, child, handle, levels - 1, tasks);
    });
    tasks[mine].result.unreadable = std::move(problems.unreadable);
}

// Stops and joins the threads, also after an exception.
struct Workers {
    std::vector<std::thread> threads;
    std::atomic<bool> stop{false};

    ~Workers() {
        stop = true;
        for (std::thread& t : threads) t.join();
    }
};

// The percentage, on the console only.
class Progress {
public:
    ~Progress() { clear(); }

    void show(size_t percent) {
        if (!enabled_) return;
        print(L"\r" + to_wstring(percent) + L"%");
        visible_ = true;
    }

    // Makes room for a part of the list.
    void beforeList() {
        clear();
        // more prints to the same console
        if (GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE) enabled_ = false;
    }

private:
    void clear() {
        if (visible_) print(L"\r    \r");
        visible_ = false;
    }

    bool enabled_ = isConsole(STD_ERROR_HANDLE);
    bool visible_ = false;
};

// Calls show(result) on this thread, in task order. Stops and returns false if show returns false.
template <class Show>
bool runTasks(std::vector<Task>& tasks, const Search& search, Show show) {
    const unsigned threadCount = std::clamp(std::thread::hardware_concurrency(), 1u, 16u);
    std::atomic<size_t> next{0}, done{0};
    std::vector<std::atomic<bool>> ready(tasks.size());
    Workers workers; // declared after what the threads use, so they end first
    for (unsigned t = 0; t < threadCount; ++t)
        workers.threads.emplace_back([&] {
            try {
                Scanner scanner(search, &workers.stop);
                for (size_t i; !workers.stop && (i = next++) < tasks.size(); ++done) {
                    scanner.scan(tasks[i].node, tasks[i].deep, tasks[i].result);
                    if (!workers.stop) ready[i] = true;
                }
            } catch (const std::bad_alloc&) {
                workers.stop = true;
            }
        });

    Progress progress;
    size_t shown = 0;
    for (int ms = 0;; ms += 10) {
        for (; shown < tasks.size() && ready[shown]; ++shown) {
            if (!tasks[shown].result.list.empty()) progress.beforeList();
            if (!show(std::move(tasks[shown].result))) return false;
        }
        if (shown == tasks.size()) return true;
        if (workers.stop) throw std::bad_alloc();
        if (ms >= 1000 && ms % 200 == 0) progress.show(done * 100 / tasks.size());
        Sleep(10);
    }
}

// ---- files ----

wstring defaultName(const wstring& text) {
    wstring name = text.substr(0, 60);
    for (wchar_t& c : name)
        if (c < 32 || wcschr(L"\\/:*?\"<>|", c)) c = L'_';
    SYSTEMTIME t;
    GetLocalTime(&t);
    return name + format(L"_%04d-%02d-%02d_%02d%02d%02d.reg", t.wYear, t.wMonth, t.wDay, t.wHour,
                         t.wMinute, t.wSecond);
}

wstring programFolder() {
    wchar_t buf[32768];
    const wstring path(buf, GetModuleFileNameW(nullptr, buf, 32768));
    return path.substr(0, path.rfind(L'\\'));
}

// Windows deletes the file when it is closed before keep(), even after a crash.
class OutputFile {
public:
    explicit OutputFile(bool isList) : isList_(isList) {}
    ~OutputFile() { drop(); }
    OutputFile(const OutputFile&) = delete;
    OutputFile& operator=(const OutputFile&) = delete;

    bool isOpen() const { return handle_ != INVALID_HANDLE_VALUE; }

    void create(const wstring& path, bool isDefault = false) {
        wchar_t full[32768];
        const DWORD n = GetFullPathNameW(path.c_str(), 32768, full, nullptr);
        const wstring wanted = n && n < 32768 ? full : path;
        // Windows would write to a hidden stream and show an empty file
        if (wanted.find(L':', wanted.rfind(L'\\') + 1) != wstring::npos)
            throw Error{L"A file name can't have a colon: " + path};
        SECURITY_ATTRIBUTES security = {sizeof security, nullptr, FALSE};
        if (backupRight) security.lpSecurityDescriptor = privateAccess();
        const auto open = [&](const wstring& name) {
            path_ = name;
            handle_ = CreateFileW(path_.c_str(), GENERIC_WRITE | DELETE, 0, &security, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
            return GetLastError();
        };
        const DWORD e = open(wanted);
        // the same search a second ago has the same default name
        for (int i = 2; isDefault && !isOpen() && i < 100; ++i)
            open(wanted.substr(0, wanted.size() - 4) + L"_" + to_wstring(i) + L".reg");
        if (!isOpen()) path_ = wanted;
        LocalFree(security.lpSecurityDescriptor);
        if (!isOpen())
            throw Error{e == ERROR_FILE_EXISTS
                            ? path_ + L" is already there. Pick another name."
                            : L"Can't create " + path_ + L" (error " + to_wstring(e) + L")."};
        deletes_ = deleteOnClose(true);
        write(isList_ ? L"\xFEFF" : kRegHeader);
    }

    void write(const wstring& s) {
        if (!isOpen()) return;
        bool ok;
        if (isList_) {
            wstring lines;
            for (wchar_t c : s) {
                if (c == L'\n') lines += L'\r';
                lines += c;
            }
            ok = writeText(handle_, lines, false);
        } else {
            ok = writeBytes(handle_, s.data(), s.size() * sizeof(wchar_t));
        }
        if (ok) return;
        drop();
        throw writeError();
    }

    void keep() {
        if (!FlushFileBuffers(handle_) || (deletes_ && !deleteOnClose(false)))
            throw writeError();
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
        print(L"Saved: " + path_ + L"\n");
    }

private:
    // Protected keys can hold passwords, and the folder may be open to everyone: only this user,
    // administrators and the system get access. Free it with LocalFree.
    static PSECURITY_DESCRIPTOR privateAccess() {
        const wstring sid = currentUserSid();
        const wstring access = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + L")";
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (sid.empty() || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                               access.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
            throw Error{L"Can't protect the file from other users, so nothing is saved."};
        return descriptor;
    }

    Error writeError() const { return {L"Can't write to " + path_ + L". Is the disk full?"}; }

    void drop() {
        if (!isOpen()) return;
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;
        if (!deletes_) DeleteFileW(path_.c_str());
    }

    bool deleteOnClose(bool on) {
        FILE_DISPOSITION_INFO info;
        info.DeleteFile = on;
        return SetFileInformationByHandle(handle_, FileDispositionInfo, &info, sizeof info);
    }

    const bool isList_;
    wstring path_;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    bool deletes_ = false;
};

// Empty if not wanted.
struct FileNames {
    wstring reg, list;
    bool isDefault = false; // reg is a default name
};

FileNames chooseFiles(const Options& o, bool asking) {
    // the current folder can be System32 after a double-click
    if (asking) return {joinPath(programFolder(), defaultName(o.text)), L"", true};
    FileNames files;
    if (o.save) files = {defaultName(o.text), L"", true};
    if (o.file.empty()) return files;
    const wstring ending = o.file.size() > 4 ? upper(o.file.substr(o.file.size() - 4)) : L"";
    if (ending == L".REG")
        files = {o.file, L""};
    else if (ending == L".TXT")
        files.list = o.file;
    else
        throw Error{L"The file name after -o must end in .reg or .txt."};
    return files;
}

void printTotal(Result& total, bool listUnreadable) {
    print(total.keys ? L"\n" + count(total.values, L"value") + L" in " +
                           count(total.keys, L"key") + L"\n"
                     : L"Nothing found.\n");
    if (total.unreadable.empty()) return;
    print(count(total.unreadable.size(), L"key") + L" not readable" +
          (listUnreadable ? L":\n" : L" (-u to list)\n"));
    if (!listUnreadable) return;
    std::sort(total.unreadable.begin(), total.unreadable.end());
    for (const wstring& path : total.unreadable) print(L"    " + printable(path) + L"\n");
}

// Shows and saves the results as they come, and adds them up.
class Report {
public:
    // Made before the search: a bad path fails now, not after it.
    Report(const FileNames& files, bool asking, bool listUnreadable)
        : wantReg_(!files.reg.empty()), wantList_(!files.list.empty()), asking_(asking),
          listUnreadable_(listUnreadable) {
        try {
            if (wantReg_) reg_.create(files.reg, files.isDefault);
        } catch (const Error& e) {
            if (!asking_) throw;
            print(e.text + L"\nIt will search, but you can't save the result.\n");
        }
        if (wantList_) list_.create(files.list);
    }

    // Returns false if nobody needs the rest.
    bool add(const Result& r) {
        try {
            reg_.write(r.reg);
        } catch (const Error& e) {
            if (!asking_) throw;
            print(e.text + L"\nNothing is saved, but here are the matches.\n");
        }
        list_.write(r.list);
        const bool shown = print(r.list, STD_OUTPUT_HANDLE);
        const DWORD e = shown ? ERROR_SUCCESS : GetLastError();
        const HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        const DWORD type = GetFileType(output);
        const bool closed = type == FILE_TYPE_PIPE &&
                            (e == ERROR_NO_DATA || e == ERROR_BROKEN_PIPE ||
                             e == ERROR_PIPE_NOT_CONNECTED || isPipeClosed(output));
        if (!shown && type == FILE_TYPE_DISK)
            throw Error{L"Can't write the list. Is the disk full?"};
        if (!shown && type == FILE_TYPE_PIPE && !closed && !wantReg_ && !wantList_)
            throw Error{L"Can't write the list to the pipe."};
        savable_ = savable_ || !r.reg.empty();
        total_.values += r.values;
        total_.keys += r.keys;
        total_.unsavable += r.unsavable;
        total_.unreadable.insert(total_.unreadable.end(), r.unreadable.begin(), r.unreadable.end());
        // The pipe was closed, by q in more for example. Only continue for a file or -u, or if
        // nothing was found yet: the exit code tells.
        return !closed || !total_.keys || wantReg_ || wantList_ || listUnreadable_;
    }

    ExitCode finish() {
        printTotal(total_, listUnreadable_);
        if (!total_.keys) return kNothing;

        if (list_.isOpen()) list_.keep();
        bool save = reg_.isOpen();
        if (asking_ && save && savable_)
            save = upper(ask(L"Save? (y/N) ").substr(0, 1)) == L"Y";
        if (save && savable_) reg_.keep();
        if (save && total_.unsavable)
            throw Error{count(total_.unsavable, L"value") +
                        L" not saved, a .reg file can't hold the name."};
        if (save && !savable_) throw Error{L"Nothing is saved, it can't read the keys it found."};
        if (!wantReg_ && !wantList_) print(L"To save this, run it again with -s.\n");
        return kFound;
    }

private:
    const bool wantReg_, wantList_, asking_, listUnreadable_;
    OutputFile reg_{false}, list_{true};
    Result total_; // without the texts
    bool savable_ = false;
};

// ---- command line ----

// Takes the word after the text.
void setKey(Options& o, const wstring& word) {
    Node ignored;
    if (!parseKey(word, ignored))
        throw Error{L"\"" + word + L"\" is not a registry key. If it belongs to the " +
                    (o.key.empty() ? L"text" : L"key") + L", use quotes: winreggrab " +
                    (o.text[0] == L'-' ? L"-- \"" : L"\"") + o.text +
                    (o.key.empty() ? L" " : L"\" \"" + o.key + L" ") + word + L"\""};
    if (!o.key.empty()) throw Error{L"It can only search one key at a time."};
    o.key = word;
}

// Takes a word like -kd. -x and -o need the argument after it, so they come last in the word.
void setOptions(Options& o, const std::vector<wstring>& args, size_t& i) {
    const wstring& word = args[i];
    for (size_t n = 1; n < word.size(); ++n) {
        const auto next = [&](const wchar_t* ifMissing) {
            if (n + 1 < word.size() || i + 1 == args.size() || args[i + 1].empty())
                throw Error{ifMissing};
            return args[++i];
        };
        switch (word[n]) {
            case L'k': o.keyNames = true; break;
            case L'v': o.valueNames = true; break;
            case L'd': o.data = true; break;
            case L'e': o.exact = true; break;
            case L'c': o.matchCase = true; break;
            case L't': o.skipBinary = true; break;
            case L's': o.save = true; break;
            case L'u': o.unreadable = true; break;
            case L'a': o.protectedKeys = true; break;
            case L'h': o.help = true; break;
            case L'x': o.skip.push_back(next(L"-x needs a key after it.")); break;
            case L'o': {
                const wstring file = next(L"-o needs a file name after it.");
                if (!o.file.empty()) throw Error{L"Only one -o file is possible."};
                o.file = file;
                break;
            }
            default:
                throw Error{L"There is no option " + word + L". winreggrab -h shows them all."};
        }
    }
}

Options parseArguments(const std::vector<wstring>& args) {
    Options o;
    bool haveText = false, onlyWords = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const wstring& a = args[i];
        if (onlyWords || a.size() < 2 || (a[0] != L'-' && a != L"/?")) {
            if (haveText)
                setKey(o, a);
            else
                o.text = a;
            haveText = true;
        } else if (a == L"--") {
            onlyWords = true;
        } else if (a == L"--help" || a == L"/?") {
            o.help = true;
        } else if (a == L"--version") {
            o.version = true;
        } else {
            setOptions(o, args, i);
        }
    }
    if (!o.keyNames && !o.valueNames && !o.data) o.keyNames = o.valueNames = o.data = true;
    return o;
}

// Does the key match, or one above it? Inside a matching key everything matches.
bool isInMatch(const Node& node, const Matcher& matcher) {
    Node parent = node;
    for (size_t end = 0; end < node.path.size(); ++end) {
        end = std::min(node.path.find(L'\\', end), node.path.size());
        parent.path = node.path.substr(0, end);
        if (matcher.key(parent)) return true;
    }
    return false;
}

// 32-bit programs have their own copy of HKLM\SOFTWARE.
void mention32BitCopy(const Node& node) {
    const wstring top = L"SOFTWARE\\", twin = L"SOFTWARE\\WOW6432Node\\";
    const wstring path = upper(node.path);
    if (node.root->handle != HKEY_LOCAL_MACHINE || path.find(top) != 0 ||
        isInside(path, L"SOFTWARE\\WOW6432NODE"))
        return;
    const wstring copy = twin + node.path.substr(top.size());
    RegKey key;
    // through a link it can be the key itself, or one in it
    if (!key.open(HKEY_LOCAL_MACHINE, copy) && !isInside(upper(key.realPath()), upper(node.real)))
        print(L"32-bit programs have their own copy, not searched now: HKLM\\" + copy + L"\n");
}

// A path from Regedit isn't always the one that is compared: HKCU is a part of HKEY_USERS.
void mentionKey(const wstring& text, bool oneKey) {
    if (text.find(L'\\') == wstring::npos) return;
    for (const wchar_t* top : {L"", L"HKCU\\", L"HKLM\\"}) {
        if (oneKey && *top) return; // the end of a path, and only looked for in that key
        Node node;
        RegKey key;
        if (!parseKey(top + text, node) || node.path.empty() || node.open(key)) continue;
        print(L"But there is such a key. To list it: winreggrab * \"" + node.fullPath() + L"\"\n");
        return;
    }
}

std::vector<Node> findStarts(const Options& o, const Matcher& matcher) {
    // HKLM and HKU hold everything, the others are views
    if (o.key.empty()) return {Node{&kRoots[0], L""}, Node{&kRoots[1], L""}};

    Node node;
    RegKey key;
    parseKey(o.key, node);
    if (const LSTATUS e = node.open(key))
        throw Error{L"Can't open " + o.key +
                    (e == ERROR_FILE_NOT_FOUND ? L". Is it spelled right?"
                                               : L" (error " + to_wstring(e) + L").")};
    node.path = storedPath(node.root->handle, node.path); // -c compares it
    node.real = key.realPath();
    node.whole = isInMatch(node, matcher);
    mention32BitCopy(node);
    return {node};
}

// The keys after -x.
Excluded skippedKeys(const Options& o, const Node& start) {
    Excluded excluded(start.inHkcr());
    for (const wstring& skip : o.skip) {
        Node node;
        RegKey key;
        if (!parseKey(skip, node) || node.open(key) == ERROR_FILE_NOT_FOUND)
            throw Error{L"Can't skip " + skip + L", there is no such key."};
        // HKCR mixes HKLM and HKCU, so their names don't say what to skip
        if (start.inHkcr() && !node.inHkcr())
            throw Error{L"When you search in HKCR, the key after -x has to be in HKCR too."};
        node.real = key.realPath();
        excluded.add(node);
    }
    return excluded;
}

// asking: started by double-click. Asks before saving.
ExitCode run(const Options& o, bool asking) {
    if (o.text.empty()) throw Error{L"No text to search for."};
    const FileNames files = chooseFiles(o, asking);
    if (o.protectedKeys) enableBackupRight();

    const bool oneKey = !o.key.empty();
    const Matcher matcher(o);
    const std::vector<Node> starts = findStarts(o, matcher);
    const Excluded excluded = skippedKeys(o, starts[0]);
    const Search search = {matcher, excluded, oneKey, excluded.oneName(upper(starts[0].real)),
                           !files.reg.empty(), files.list.empty() && isConsole(STD_OUTPUT_HANDLE)};
    Report report(files, asking, o.unreadable);

    print(L"Searching...\n");
    std::vector<Task> tasks;
    Scanner planner(search);
    for (const Node& node : starts) {
        RegKey key;
        if (!search.excluded.contains(node) && !node.open(key))
            plan(planner, node, key.get(), oneKey ? 2 : 3, tasks);
    }
    // by value, frees it after each call
    const auto show = [&](const Result r) { return report.add(r); };
    if (!runTasks(tasks, search, show)) return kFound;
    const ExitCode code = report.finish();
    if (code == kNothing && o.keyNames) mentionKey(o.text, oneKey);
    return code;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    const bool asking = argc < 2;
    ExitCode code = kFailed;
    try {
        Options o = parseArguments(std::vector<wstring>(argv + 1, argv + argc));
        if (o.help || o.version) {
            print(o.help ? kHelp : kVersion, STD_OUTPUT_HANDLE);
            return 0;
        }
        if (asking) {
            print(wstring(kHelp) + L"\nSearch for (no quotes): ");
            o.text = readLine();
        }
        code = run(o, asking);
    } catch (const Error& e) {
        print(e.text + L"\n");
    } catch (const std::exception&) { // bad_alloc, or no thread could be started
        print(L"Too many matches, the memory is full. Try a longer text, or search one key.\n");
    }
    DWORD ids[2];
    if (asking && GetConsoleProcessList(ids, 2) == 1) // our own window, it would close now
        ask(L"\nPress Enter to close.");
    return code;
}
