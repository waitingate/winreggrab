// winreggrab - search the Windows registry, save matches to a .reg file.
// Never writes to the registry.

#ifndef UNICODE
#define UNICODE
#endif
#include <windows.h>
#include <sddl.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cwchar>
#include <exception>
#include <new>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

// Stops MinGW from turning x567* into file names.
extern "C" int _dowildcard;
int _dowildcard = 0;

namespace {

using std::to_wstring;
using std::wstring;
using Number = unsigned long long;

const wchar_t kVersion[] = L"winreggrab 2.2.1\n";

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

// The list goes to stdout, the rest to stderr.
bool print(const wstring& s, DWORD stream = STD_ERROR_HANDLE) {
    return writeText(GetStdHandle(stream), s, isConsole(stream));
}

wstring readLine() {
    wchar_t buf[512];
    DWORD n = 0;
    ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), buf, 512, &n, nullptr);
    while (n && (buf[n - 1] == L'\r' || buf[n - 1] == L'\n')) --n;
    return wstring(buf, n);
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
        const REGSAM access = KEY_READ | KEY_WOW64_64KEY;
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
    bool whole = false;  // a key name matched: take everything
    bool inLink = false; // reached through a link

    wstring fullPath() const { return joinPath(root->longName, path); }
    LSTATUS open(RegKey& key) const { return key.open(root->handle, path); }
};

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
    return false;
}

// Subkeys and values are read by index. If another program adds or deletes one, the indexes shift
// and an entry can be skipped or read twice. So a changed key is read again, at most 5 rounds, and
// use() is called for new names only. read(index) puts the name of an entry into name.
template <class Read, class Use>
LSTATUS forEachName(HKEY key, const wstring& name, Read read, Use use) {
    std::unordered_set<wstring> seen;
    for (int round = 0; round < 5; ++round) {
        FILETIME began, written = {};
        GetSystemTimeAsFileTime(&began);
        LSTATUS e;
        for (DWORD i = 0; !(e = read(i)); ++i)
            if (seen.insert(name).second) use();
        if (e != ERROR_NO_MORE_ITEMS) return e;
        if (seen.empty()) break;
        RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, &written);
        if (CompareFileTime(&written, &began) < 0) break;
    }
    return ERROR_SUCCESS;
}

// Those it could read, if there is an error.
std::vector<wstring> subkeyNames(HKEY key, LSTATUS* error = nullptr) {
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
    const LSTATUS e = forEachName(key, name, read, [&] { names.push_back(name); });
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
    void add(const Node& node) {
        const wstring full = upper(node.fullPath());
        const wstring key = oneName(full);
        keys_.push_back(key);
        // a key below this one can have its other name outside: HKCU\Software\Classes
        for (const auto& [from, to] : renames_)
            if (isInside(from, key)) keys_.push_back(to);
        if (node.root->handle != HKEY_CLASSES_ROOT) return;
        // HKCR shows these two as one
        const wstring rest = full.substr(wcslen(node.root->longName));
        keys_.push_back(L"HKEY_LOCAL_MACHINE\\SOFTWARE\\CLASSES" + rest);
        keys_.push_back(user_ + L"_CLASSES" + rest);
    }

    bool contains(const Node& node) const {
        if (keys_.empty()) return false;
        const wstring path = oneName(upper(node.fullPath()));
        return std::any_of(keys_.begin(), keys_.end(),
                           [&](const wstring& key) { return isInside(path, key); });
    }

private:
    using Renames = std::vector<std::pair<wstring, wstring>>;

    wstring oneName(wstring path) const {
        for (const auto& [from, to] : renames_)
            if (isInside(path, from)) path = to + path.substr(from.size());
        return path;
    }

    // In this order: a later one can apply to the result of an earlier one.
    Renames makeRenames() const {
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
        return renames;
    }

    std::vector<wstring> keys_;
    const wstring user_ = L"HKEY_USERS\\" + upper(currentUserSid()); // what HKCU points to
    // Made once, contains() runs for every key. After user_, which it uses.
    const Renames renames_ = makeRenames();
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
          isAscii_(std::all_of(o.text.begin(), o.text.end(), [](wchar_t c) { return c < 128; })) {}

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
        if (v.isText()) return anyPart(v.text());
        return !o_.skipBinary && bytes(v.data, v.size);
    }

    // Where a long text matched.
    size_t find(const wstring& s) const { return contains_ ? fold(s).find(needle_) : 0; }

private:
    wstring fold(const wstring& s) const { return o_.matchCase ? s : upper(s); }

    bool test(const wstring& folded) const {
        if (contains_) return folded.find(needle_) != wstring::npos;
        return pattern_ ? fitsPattern(folded, needle_) : folded == needle_;
    }

    // Whole numbers only: 80 is not in 8080.
    bool number(Number n) const {
        if (isNumber_) return n == number_;
        return pattern_ && (test(fold(to_wstring(n))) || test(fold(hex(n))));
    }

    // Zeros separate the texts of a list.
    bool anyPart(const wstring& s) const {
        const wstring folded = fold(s);
        if (contains_) return test(folded);
        for (size_t i = 0;;) {
            const size_t end = std::min(folded.find(L'\0', i), folded.size());
            if (test(folded.substr(i, end - i))) return true;
            i = end + 1;
            if (i >= folded.size()) return false;
        }
    }

    // Text in binary data: UTF-16 at an even or odd offset, Latin-1 or UTF-8.
    bool bytes(const BYTE* data, size_t size) const {
        for (size_t start = 0; start < 2 && start < size; ++start)
            if (anyPart(utf16Text(data + start, size - start))) return true;
        if (anyPart(wstring(data, data + size))) return true;
        if (isAscii_) return false; // same bytes in UTF-8
        const int bytes = static_cast<int>(size);
        const char* text = reinterpret_cast<const char*>(data);
        wstring s(size, L'\0'); // always enough
        s.resize(static_cast<size_t>(MultiByteToWideChar(CP_UTF8, 0, text, bytes, &s[0], bytes)));
        return anyPart(s);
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
        if (node.open(key))
            out.unreadable.push_back(node.fullPath());
        else
            scan(node, key.get(), deep, out);
    }

    // Links are skipped, a full search finds their targets anyway. CurrentControlSet is the
    // exception: it is searched, its target is not. In one key links are followed, once.
    template <class Visit>
    void forEachChild(const Node& node, HKEY key, Result& out, Visit visit) {
        LSTATUS error;
        const std::vector<wstring> names = subkeyNames(key, &error);
        if (error) out.unreadable.push_back(node.fullPath());
        const bool isSystem = upper(node.fullPath()) == L"HKEY_LOCAL_MACHINE\\SYSTEM";
        for (const wstring& name : names) {
            if (stop_ && *stop_) return;
            const wstring upperName = isSystem ? upper(name) : L"";
            if (isSystem && upperName == controlSet_) continue;
            const bool isCurrent = upperName == L"CURRENTCONTROLSET" && !controlSet_.empty();

            Node next = node;
            next.path = joinPath(node.path, name);
            if (search_.excluded.contains(next)) continue;
            // Windows would cut the name at the zero and open another key, or this one again
            if (name.find(L'\0') != wstring::npos) {
                out.unreadable.push_back(next.fullPath());
                continue;
            }
            RegKey child;
            LSTATUS e = child.open(key, name, REG_OPTION_OPEN_LINK);
            if (!e && child.isLink()) {
                if (!isCurrent && (!search_.followLinks || node.inLink)) continue;
                next.inLink = node.inLink || !isCurrent;
                e = child.open(key, name);
            }
            if (e) {
                out.unreadable.push_back(next.fullPath());
                continue;
            }
            next.whole = node.whole || search_.matcher.key(next);
            visit(next, child.get());
        }
    }

private:
    void scan(const Node& node, HKEY key, bool deep, Result& out) {
        scanValues(node, key, out);
        if (deep)
            forEachChild(node, key, out, [&](const Node& child, HKEY handle) {
                scan(child, handle, true, out);
            });
    }

    void scanValues(const Node& node, HKEY key, Result& out) {
        const bool badPath = hasControl(node.path);
        wstring reg, list;
        size_t found = 0, bad = 0;
        Value v;
        const auto read = [&](DWORD index) { return readValue(key, index, v); };
        const LSTATUS e = forEachName(key, v.name, read, [&] {
            if (!node.whole && !search_.matcher.value(v)) return;
            ++found;
            list += listLine(v, search_);
            if (badPath || hasControl(v.name))
                ++bad;
            else if (search_.wantReg)
                reg += (v.name.empty() ? L"@" : quoted(v.name)) + L"=" + regData(v) + L"\r\n";
        });
        const wstring path = node.fullPath();
        if (e) out.unreadable.push_back(path);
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
    tasks.push_back({node, levels == 0, {}});
    if (levels == 0) return;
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

    void create(const wstring& path) {
        wchar_t full[32768];
        const DWORD n = GetFullPathNameW(path.c_str(), 32768, full, nullptr);
        path_ = n && n < 32768 ? full : path;
        SECURITY_ATTRIBUTES security = {sizeof security, nullptr, FALSE};
        if (backupRight) security.lpSecurityDescriptor = privateAccess();
        handle_ = CreateFileW(path_.c_str(), GENERIC_WRITE | DELETE, 0, &security, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
        const DWORD e = GetLastError();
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
};

FileNames chooseFiles(const Options& o, bool asking) {
    // the current folder can be System32 after a double-click
    if (asking) return {joinPath(programFolder(), defaultName(o.text)), L""};
    FileNames files;
    if (o.save) files.reg = defaultName(o.text);
    if (o.file.empty()) return files;
    const wstring ending = o.file.size() > 4 ? upper(o.file.substr(o.file.size() - 4)) : L"";
    if (ending == L".REG")
        files.reg = o.file;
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
            if (wantReg_) reg_.create(files.reg);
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
        const DWORD output = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
        if (!shown && output == FILE_TYPE_DISK)
            throw Error{L"Can't write the list. Is the disk full?"};
        savable_ = savable_ || !r.reg.empty();
        total_.values += r.values;
        total_.keys += r.keys;
        total_.unsavable += r.unsavable;
        total_.unreadable.insert(total_.unreadable.end(), r.unreadable.begin(), r.unreadable.end());
        // The pipe was closed, by q in more for example. Only continue for a file or -u.
        return shown || output != FILE_TYPE_PIPE || wantReg_ || wantList_ || listUnreadable_;
    }

    ExitCode finish() {
        printTotal(total_, listUnreadable_);
        if (!total_.keys) return kNothing;

        if (list_.isOpen()) list_.keep();
        bool save = wantReg_;
        if (asking_)
            save = reg_.isOpen() && savable_ &&
                   upper(ask(L"Save? (y/N) ").substr(0, 1)) == L"Y";
        if (save && savable_) reg_.keep();
        if (save && total_.unsavable)
            throw Error{count(total_.unsavable, L"value") +
                        L" not saved, a .reg file can't hold the name."};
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
                    (o.key.empty() ? L"text" : L"key") + L", use quotes: winreggrab \"" + o.text +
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
    if (!key.open(HKEY_LOCAL_MACHINE, copy, REG_OPTION_OPEN_LINK) && !key.isLink())
        print(L"32-bit programs have their own copy, not searched now: HKLM\\" + copy + L"\n");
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
    node.whole = isInMatch(node, matcher);
    mention32BitCopy(node);
    return {node};
}

// The keys after -x.
Excluded skippedKeys(const Options& o, const Node& start) {
    Excluded excluded;
    for (const wstring& skip : o.skip) {
        Node node;
        RegKey key;
        if (!parseKey(skip, node) || node.open(key) == ERROR_FILE_NOT_FOUND)
            throw Error{L"Can't skip " + skip + L", there is no such key."};
        // HKCR mixes HKLM and HKCU, so their names don't say what to skip
        if (start.root->handle == HKEY_CLASSES_ROOT && node.root->handle != HKEY_CLASSES_ROOT)
            throw Error{L"When you search in HKCR, the key after -x has to be in HKCR too."};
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
    const Search search = {matcher, skippedKeys(o, starts[0]), oneKey, !files.reg.empty(),
                           files.list.empty() && isConsole(STD_OUTPUT_HANDLE)};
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
    return runTasks(tasks, search, show) ? report.finish() : kFound;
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
            print(wstring(kHelp) + L"\nSearch for: ");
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
