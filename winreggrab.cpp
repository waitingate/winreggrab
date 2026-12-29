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

wstring hex(Number n) {
    wchar_t buf[24];
    swprintf(buf, 24, L"0x%llx", n);
    return buf;
}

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

// Subkeys and values are read by number. When another program adds or deletes one meanwhile, the
// numbers shift and one can be missed. So read a changed key again and add what is new.
class Rereader {
public:
    explicit Rereader(HKEY key) : key_(key) {}

    // Has the key changed since this round began? Gives up on a key that never stops changing.
    bool again() {
        if (names_.empty()) return false; // nothing that could shift
        const Number began = began_;
        began_ = now();
        known_ = names_.size();
        FILETIME written = {};
        RegQueryInfoKeyW(key_, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                         nullptr, nullptr, &written);
        return number(written) >= began && ++rounds_ < 5;
    }

    bool isNew(const wstring& name) {
        const auto end = names_.begin() + static_cast<std::ptrdiff_t>(known_);
        if (std::find(names_.begin(), end, name) != end) return false;
        if (!names_.empty() && names_.back() == name) return false; // the numbers shifted up
        names_.push_back(name);
        return true;
    }

    std::vector<wstring>& names() { return names_; }

private:
    static Number number(const FILETIME& t) {
        return static_cast<Number>(t.dwHighDateTime) << 32 | t.dwLowDateTime;
    }
    static Number now() {
        FILETIME t;
        GetSystemTimeAsFileTime(&t);
        return number(t);
    }

    const HKEY key_;
    Number began_ = now();
    std::vector<wstring> names_;
    size_t known_ = 0; // names from earlier rounds
    int rounds_ = 0;
};

// Those it could read, if there is an error.
std::vector<wstring> subkeyNames(HKEY key, LSTATUS* error = nullptr) {
    Rereader reader(key);
    LSTATUS e;
    do {
        wchar_t name[256];
        for (DWORD i = 0, length;; ++i) {
            length = 256;
            e = RegEnumKeyExW(key, i, name, &length, nullptr, nullptr, nullptr, nullptr);
            if (e) break;
            reader.isNew(wstring(name, length));
        }
    } while (e == ERROR_NO_MORE_ITEMS && reader.again());
    if (error) *error = e == ERROR_NO_MORE_ITEMS ? ERROR_SUCCESS : e;
    return std::move(reader.names());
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
    wchar_t buf[32];
    swprintf(buf, 32, L"CONTROLSET%03lu", number);
    return buf;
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
    wstring oneName(wstring path) const {
        for (const auto& [from, to] : renames_)
            if (isInside(path, from)) path = to + path.substr(from.size());
        return path;
    }

    // In this order: a later one can apply to the result of an earlier one.
    std::vector<std::pair<wstring, wstring>> makeRenames() const {
        const wstring system = L"HKEY_LOCAL_MACHINE\\SYSTEM\\";
        const wstring profiles = system + L"CURRENTCONTROLSET\\HARDWARE PROFILES\\";
        std::vector<std::pair<wstring, wstring>> renames = {{L"HKEY_CURRENT_USER", user_}};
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
    const std::vector<std::pair<wstring, wstring>> renames_ = makeRenames();
};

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
    wstring text() const {
        wstring s(size / 2, L'\0');
        if (!s.empty()) memcpy(&s[0], data, s.size() * 2);
        return s;
    }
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
        : o_(o), all_(!o.keyNames && !o.valueNames && !o.data), needle_(fold(o.text)),
          pattern_(!o.exact && o.text.find_first_of(L"*?") != wstring::npos),
          contains_(!o.exact && !pattern_), isPath_(o.text.find(L'\\') != wstring::npos),
          isNumber_(!pattern_ && parseNumber(o.text, number_)),
          isAscii_(std::all_of(o.text.begin(), o.text.end(), [](wchar_t c) { return c < 128; })) {}

    bool key(const Node& node) const {
        if (!all_ && !o_.keyNames) return false;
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
        if ((all_ || o_.valueNames) && test(fold(v.name))) return true;
        if (!all_ && !o_.data) return false;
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

    // Text in binary data: UTF-16 at an even or odd offset, one byte per letter, or UTF-8.
    bool bytes(const BYTE* data, size_t size) const {
        for (size_t start = 0; start < 2 && start < size; ++start) {
            const Value part = {L"", REG_BINARY, data + start, size - start};
            if (anyPart(part.text())) return true;
        }
        if (anyPart(wstring(data, data + size))) return true;
        if (isAscii_) return false; // the same letters in UTF-8, already compared
        const int bytes = static_cast<int>(size);
        const char* text = reinterpret_cast<const char*>(data);
        wstring s(size, L'\0'); // never longer than the bytes
        s.resize(static_cast<size_t>(MultiByteToWideChar(CP_UTF8, 0, text, bytes, &s[0], bytes)));
        return anyPart(s);
    }

    const Options& o_;
    Number number_ = 0;
    bool all_;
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
    wchar_t buf[24];
    if (v.type == REG_SZ && v.size && v.size % 2 == 0) {
        wstring s = v.text();
        const bool ended = s.back() == L'\0';
        s.pop_back();
        if (ended && !hasControl(s)) return quoted(s);
    }
    if (v.type == REG_DWORD && v.isNumber()) {
        swprintf(buf, 24, L"dword:%08llx", v.number());
        return buf;
    }
    if (v.type == REG_BINARY) return L"hex:" + hexBytes(v);
    swprintf(buf, 24, L"hex(%lx):", v.type);
    return buf + hexBytes(v);
}

// ---- search ----

struct Search {
    Matcher matcher;
    Excluded excluded;
    bool followLinks;
    bool wantReg;
    bool cutLong;
};

struct Result {
    wstring reg, list;
    size_t values = 0, keys = 0;
    size_t unsavable = 0; // a .reg file can't hold the name
    std::vector<wstring> unreadable;
};

wstring listLine(const Value& v, const Search& search) {
    const size_t kMax = 100, kBefore = 30;
    wstring s;
    if (v.isText()) {
        s = v.text();
        while (!s.empty() && s.back() == L'\0') s.pop_back();
        if (search.cutLong && s.size() > kMax) {
            const size_t at = search.matcher.find(s), last = s.size() - kMax;
            const size_t from = at == wstring::npos || at < kMax / 2 ? 0 : std::min(at - kBefore, last);
            s = (from ? L"..." : L"") + s.substr(from, kMax) + (from < last ? L"..." : L"");
        }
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
    // Leaves its result unfinished once stop is set.
    explicit Scanner(const Search& search, const std::atomic<bool>* stop = nullptr)
        : search_(search), stop_(stop) {}

    void scan(const Node& node, bool deep, Result& out) {
        RegKey key;
        if (key.open(node.root->handle, node.path))
            out.unreadable.push_back(node.fullPath());
        else
            scan(node, key.get(), deep, out);
    }

    // Links are skipped, a full search finds their targets anyway. CurrentControlSet is the
    // exception: it is searched, its target is not. In one key links are followed, once.
    template <class Visit>
    void forEachChild(const Node& node, HKEY key, Result& out, Visit visit) {
        const bool isSystem = upper(node.fullPath()) == L"HKEY_LOCAL_MACHINE\\SYSTEM";
        for (const wstring& name : childNames(node, key, out)) {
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
        LSTATUS e;
        Rereader reader(key);
        do {
            for (DWORD i = 0; !(e = readValue(key, i, v)); ++i) {
                if (!reader.isNew(v.name)) continue;
                if (!node.whole && !search_.matcher.value(v)) continue;
                ++found;
                list += listLine(v, search_);
                if (badPath || hasControl(v.name))
                    ++bad;
                else if (search_.wantReg)
                    reg += (v.name.empty() ? L"@" : quoted(v.name)) + L"=" + regData(v) + L"\r\n";
            }
        } while (e == ERROR_NO_MORE_ITEMS && reader.again());
        const wstring path = node.fullPath();
        if (e != ERROR_NO_MORE_ITEMS) out.unreadable.push_back(path);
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

    static std::vector<wstring> childNames(const Node& node, HKEY key, Result& out) {
        LSTATUS e;
        std::vector<wstring> names = subkeyNames(key, &e);
        if (e) out.unreadable.push_back(node.fullPath());
        return names;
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

// Waits for its threads, also when an error ends the search early.
struct Workers {
    std::vector<std::thread> threads;
    std::atomic<bool> stop{false};

    ~Workers() {
        stop = true;
        for (std::thread& t : threads) t.join();
    }
};

// Calls show(result) on this thread, in the order of the tasks, as soon as each is ready.
// Ends early and returns false if show does.
template <class Show>
bool runTasks(std::vector<Task>& tasks, const Search& search, Show show) {
    const unsigned threadCount = std::clamp(std::thread::hardware_concurrency(), 1u, 16u);
    std::atomic<size_t> next{0}, done{0};
    std::vector<std::atomic<bool>> ready(tasks.size());
    Workers workers; // last, so its threads end before what they use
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

    bool showPercent = isConsole(STD_ERROR_HANDLE);
    const bool piped = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE)) == FILE_TYPE_PIPE;
    bool percent = false; // is it on the screen?
    const auto clearPercent = [&] {
        if (percent) print(L"\r    \r");
        percent = false;
    };
    size_t shown = 0;
    for (int ms = 0;; ms += 10) {
        for (; shown < tasks.size() && ready[shown]; ++shown) {
            if (!tasks[shown].result.list.empty()) {
                clearPercent();
                // the next program, such as more, writes on the same screen when it likes
                if (piped) showPercent = false;
            }
            if (!show(std::move(tasks[shown].result))) return false;
        }
        if (shown == tasks.size() || workers.stop) break; // stop: out of memory
        if (showPercent && ms >= 1000 && ms % 200 == 0) {
            print(L"\r" + to_wstring(done * 100 / tasks.size()) + L"%");
            percent = true;
        }
        Sleep(10);
    }
    clearPercent();
    if (shown < tasks.size()) throw std::bad_alloc();
    return true;
}

// ---- files ----

wstring defaultName(const wstring& text) {
    wstring name = text.substr(0, 60);
    for (wchar_t& c : name)
        if (c < 32 || wcschr(L"\\/:*?\"<>|", c)) c = L'_';
    SYSTEMTIME t;
    GetLocalTime(&t);
    wchar_t buf[40];
    swprintf(buf, 40, L"_%04d-%02d-%02d_%02d%02d%02d.reg", t.wYear, t.wMonth, t.wDay, t.wHour,
             t.wMinute, t.wSecond);
    return name + buf;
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

Options parseArguments(const std::vector<wstring>& args) {
    Options o;
    bool haveText = false, onlyWords = false;
    for (size_t i = 0; i < args.size(); ++i) {
        const wstring& a = args[i];
        if (!onlyWords && a == L"--") {
            onlyWords = true;
        } else if (!onlyWords && (a == L"--help" || a == L"/?")) {
            o.help = true;
        } else if (!onlyWords && a == L"--version") {
            o.version = true;
        } else if (onlyWords || a.size() < 2 || a[0] != L'-') {
            if (haveText)
                setKey(o, a);
            else
                o.text = a;
            haveText = true;
        } else {
            for (size_t n = 1; n < a.size(); ++n) switch (a[n]) {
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
                case L'x':
                case L'o':
                    if (n + 1 < a.size() || i + 1 == args.size() || args[i + 1].empty())
                        throw Error{wstring(L"-") + a[n] +
                                    (a[n] == L'x' ? L" needs a key after it." : L" needs a file name after it.")};
                    ++i;
                    if (a[n] == L'x')
                        o.skip.push_back(args[i]);
                    else
                        o.file = args[i];
                    n = a.size();
                    break;
                default: throw Error{L"There is no option " + a + L". winreggrab -h shows them all."};
            }
        }
    }
    return o;
}

std::vector<Node> findStarts(const Options& o, const Matcher& matcher) {
    // HKLM and HKU hold everything, the others are views
    if (o.key.empty()) return {Node{&kRoots[0], L""}, Node{&kRoots[1], L""}};

    Node node;
    RegKey key;
    parseKey(o.key, node);
    if (const LSTATUS e = key.open(node.root->handle, node.path))
        throw Error{L"Can't open " + o.key +
                    (e == ERROR_FILE_NOT_FOUND ? L". Is it spelled right?"
                                               : L" (error " + to_wstring(e) + L").")};
    node.path = storedPath(node.root->handle, node.path); // -c compares it

    // Inside a matching key everything matches.
    Node parent = node;
    for (size_t end = 0; end < node.path.size() && !node.whole; ++end) {
        end = std::min(node.path.find(L'\\', end), node.path.size());
        parent.path = node.path.substr(0, end);
        node.whole = matcher.key(parent);
    }

    // 32-bit programs have their own copy of HKLM\SOFTWARE.
    const wstring top = L"SOFTWARE\\", twin = L"SOFTWARE\\WOW6432Node\\";
    if (node.root->handle == HKEY_LOCAL_MACHINE && upper(node.path).find(top) == 0 &&
        !isInside(upper(node.path), L"SOFTWARE\\WOW6432NODE")) {
        const wstring other = twin + node.path.substr(top.size());
        if (!key.open(HKEY_LOCAL_MACHINE, other, REG_OPTION_OPEN_LINK) && !key.isLink())
            print(L"32-bit programs have their own copy, not searched now: HKLM\\" + other + L"\n");
    }
    return {node};
}

// Adds the keys after -x.
void addSkipped(const Options& o, const Node& start, Excluded& excluded) {
    for (const wstring& skip : o.skip) {
        Node node;
        RegKey key;
        if (!parseKey(skip, node) ||
            key.open(node.root->handle, node.path) == ERROR_FILE_NOT_FOUND)
            throw Error{L"Can't skip " + skip + L", there is no such key."};
        // HKCR mixes HKLM and HKCU, so their names don't say what to skip
        if (start.root->handle == HKEY_CLASSES_ROOT && node.root->handle != HKEY_CLASSES_ROOT)
            throw Error{L"When you search in HKCR, the key after -x has to be in HKCR too."};
        excluded.add(node);
    }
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

// asking: started by double-click. Asks before saving, and saves next to the program because the
// current folder can be System32.
ExitCode run(const Options& o, bool asking) {
    if (o.text.empty()) throw Error{L"What should it search for? Give it a text."};
    const wstring ending = o.file.size() > 4 ? upper(o.file.substr(o.file.size() - 4)) : L"";
    const bool isList = ending == L".TXT";
    if (!o.file.empty() && !isList && ending != L".REG")
        throw Error{L"The file after -o has to end in .reg, or in .txt for a plain list."};
    if (o.protectedKeys) enableBackupRight();

    const bool wantReg = asking || o.save || (!o.file.empty() && !isList);
    Search search = {Matcher(o), Excluded(), !o.key.empty(), wantReg,
                     !isList && isConsole(STD_OUTPUT_HANDLE)};
    const std::vector<Node> starts = findStarts(o, search.matcher);
    addSkipped(o, starts[0], search.excluded);

    // Created first: a bad path fails now, not after the search.
    OutputFile reg(false), list(true);
    if (asking) {
        try {
            reg.create(joinPath(programFolder(), defaultName(o.text)));
        } catch (const Error& e) {
            print(e.text + L"\nIt will search, but you can't save the result.\n");
        }
    } else if (wantReg) {
        reg.create(o.file.empty() || isList ? defaultName(o.text) : o.file);
    }
    if (isList) list.create(o.file);

    print(L"Searching...\n");
    std::vector<Task> tasks;
    Scanner planner(search);
    for (const Node& node : starts) {
        RegKey key;
        if (!search.excluded.contains(node) && !key.open(node.root->handle, node.path))
            plan(planner, node, key.get(), o.key.empty() ? 3 : 2, tasks);
    }

    Result total; // without the texts
    bool savable = false;
    const auto show = [&](const Result r) { // a copy of its own, freed after each call
        try {
            reg.write(r.reg);
        } catch (const Error& e) {
            if (!asking) throw;
            print(e.text + L"\nNothing is saved, but here are the matches.\n");
        }
        list.write(r.list);
        const bool shown = print(r.list, STD_OUTPUT_HANDLE);
        const DWORD output = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
        if (!shown && output == FILE_TYPE_DISK)
            throw Error{L"Can't write the list. Is the disk full?"};
        savable = savable || !r.reg.empty();
        total.values += r.values;
        total.keys += r.keys;
        total.unsavable += r.unsavable;
        total.unreadable.insert(total.unreadable.end(), r.unreadable.begin(), r.unreadable.end());
        // a pipe can close early, that is no error: more, for example. Go on only for a file or -u
        return shown || output != FILE_TYPE_PIPE || wantReg || isList || o.unreadable;
    };
    if (!tasks.empty() && !runTasks(tasks, search, show)) return kFound;

    printTotal(total, o.unreadable);
    if (!total.keys) return kNothing;

    if (list.isOpen()) list.keep();
    bool save = wantReg;
    if (asking)
        save = reg.isOpen() && savable && upper(ask(L"Save? (y/N) ").substr(0, 1)) == L"Y";
    if (save && savable) reg.keep();
    if (save && total.unsavable)
        throw Error{count(total.unsavable, L"value") + L" not saved, a .reg file can't hold the name."};
    if (!wantReg && !isList) print(L"To save this, run it again with -s.\n");
    return kFound;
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
    } catch (const std::exception&) { // bad_alloc, or Windows has no more threads
        print(L"Too many matches, the memory is full. Try a longer text, or search one key.\n");
    }
    DWORD ids[2];
    if (asking && GetConsoleProcessList(ids, 2) == 1) // our own window, it would close now
        ask(L"\nPress Enter to close.");
    return code;
}
