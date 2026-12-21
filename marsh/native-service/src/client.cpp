#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winsvc.h>
#include <wincrypt.h>
#include <algorithm>
#include <cwchar>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Crypt32.lib")

namespace {
constexpr wchar_t kServiceName[] = L"MarshProtectionService";
constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\MarshAV_IPC";
constexpr size_t kMaxResponse = 64 * 1024;

std::wstring NormalizePath(std::wstring path) {
    if (path.size() >= 2 && path.front() == L'"' && path.back() == L'"') path = path.substr(1, path.size() - 2);
    wchar_t full[32768]{};
    const DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(std::size(full)), full, nullptr);
    return n > 0 && n < std::size(full) ? std::wstring(full, n) : std::wstring();
}

bool SamePath(const std::wstring& left, const std::wstring& right) {
    return !left.empty() && !right.empty() && CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
}


bool VerifyPipeServer(HANDLE pipe, std::wstring& reason) {
    ULONG serverPid = 0;
    if (!GetNamedPipeServerProcessId(pipe, &serverPid) || serverPid == 0) {
        reason = L"Could not identify the named-pipe server process.";
        return false;
    }

    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) { reason = L"Could not open the Service Control Manager."; return false; }
    SC_HANDLE service = OpenServiceW(manager, kServiceName, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!service) { CloseServiceHandle(manager); reason = L"The Marsh Protection Service is not registered."; return false; }

    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    const bool statusOk = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &needed) != FALSE;
    DWORD configBytes = 0;
    QueryServiceConfigW(service, nullptr, 0, &configBytes);
    std::vector<BYTE> configStorage(configBytes);
    const bool configOk = configBytes > 0 && QueryServiceConfigW(service, reinterpret_cast<QUERY_SERVICE_CONFIGW*>(configStorage.data()), configBytes, &configBytes) != FALSE;
    CloseServiceHandle(service);
    CloseServiceHandle(manager);

    if (!statusOk || !configOk) {
        reason = L"Could not query the registered service status and configuration from SCM.";
        return false;
    }

    // Bind the connected pipe to the one-process Windows service through SCM.
    // Opening a LocalService process for query access
    // is not guaranteed for an interactive client because process-object DACLs vary.
    // The pipe server PID must exactly match the running SCM service PID; SCM must
    // report a dedicated own-process service, the expected LocalService account,
    // and the fixed executable path under the protected Program Files directory.
    if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0 || status.dwProcessId != serverPid ||
        (status.dwServiceType & SERVICE_WIN32_OWN_PROCESS) == 0) {
        reason = L"Named-pipe server PID or service type does not match the running own-process SCM service.";
        return false;
    }

    const auto* config = reinterpret_cast<const QUERY_SERVICE_CONFIGW*>(configStorage.data());
    if ((config->dwServiceType & SERVICE_WIN32_OWN_PROCESS) == 0) {
        reason = L"SCM configuration is not a dedicated own-process Windows service.";
        return false;
    }
    const bool accountOk = config->lpServiceStartName &&
        CompareStringOrdinal(config->lpServiceStartName, -1, L"NT AUTHORITY\\LocalService", -1, TRUE) == CSTR_EQUAL;
    if (!accountOk) {
        reason = L"SCM configuration does not identify the expected LocalService account.";
        return false;
    }
    wchar_t expanded[32768]{};
    const DWORD expandedCount = ExpandEnvironmentStringsW(config->lpBinaryPathName, expanded, static_cast<DWORD>(std::size(expanded)));
    if (expandedCount == 0 || expandedCount >= std::size(expanded)) {
        reason = L"Registered service executable path could not be resolved.";
        return false;
    }
    const std::wstring configuredPath = NormalizePath(expanded);
    wchar_t programFiles[MAX_PATH]{};
    const DWORD pfCount = GetEnvironmentVariableW(L"ProgramFiles", programFiles, MAX_PATH);
    if (pfCount == 0 || pfCount >= MAX_PATH) { reason = L"Program Files location could not be resolved."; return false; }
    const std::wstring expectedPath = NormalizePath(std::wstring(programFiles) + L"\\MarshAntiVirus\\Service\\MarshProtectionService.exe");
    if (!SamePath(configuredPath, expectedPath)) {
        reason = L"Registered service path is not the expected protected Program Files location.";
        return false;
    }

    // The service's SCM-registered path is fixed to Program Files, and the
    // installer applies read/execute-only ACLs for unprivileged principals.
    // SCM PID equality above binds this live pipe to that configured service.
    // Avoid process-object queries: LocalService ACLs may deny interactive
    // users PROCESS_QUERY_LIMITED_INFORMATION even when the pipe and SCM checks
    // succeed. This is not treated as a reason to weaken the pipe ACL or run as admin.
    return true;
}

bool WideToUtf8(const std::wstring& input, std::string& output) {
    if (input.empty() || input.size() > 4096) return false;
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0 || count > 8192) return false;
    output.resize(count);
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()), output.data(), count, nullptr, nullptr) == count;
}

std::string Base64(const std::string& input) {
    DWORD chars = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &chars)) return {};
    std::string result(chars, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, result.data(), &chars)) return {};
    if (!result.empty() && result.back() == '\0') result.pop_back();
    return result;
}

bool WriteAll(HANDLE pipe, const std::string& request) {
    std::string line = request + "\n";
    size_t offset = 0;
    while (offset < line.size()) {
        DWORD written = 0;
        const DWORD remaining = static_cast<DWORD>(std::min<size_t>(line.size() - offset, 8192));
        if (!WriteFile(pipe, line.data() + offset, remaining, &written, nullptr) || written == 0) return false;
        offset += written;
    }
    return true;
}

bool ReadLine(HANDLE pipe, std::string& response) {
    response.clear();
    char buffer[1024];
    while (response.size() < kMaxResponse) {
        DWORD count = 0;
        if (!ReadFile(pipe, buffer, sizeof(buffer), &count, nullptr) || count == 0) return false;
        for (DWORD i = 0; i < count; ++i) {
            if (buffer[i] == '\n') return true;
            if (buffer[i] != '\r') response.push_back(buffer[i]);
            if (response.size() > kMaxResponse) return false;
        }
    }
    return false;
}

int RunClient(const std::string& request) {
    if (!WaitNamedPipeW(kPipeName, 3000)) {
        std::cerr << "Native service pipe is not available. Install and start MarshProtectionService first.\n";
        return 10;
    }
    HANDLE pipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        std::cerr << "Could not connect to the native service pipe.\n";
        return 11;
    }
    std::wstring reason;
    if (!VerifyPipeServer(pipe, reason)) {
        CloseHandle(pipe);
        std::wcerr << L"Native service identity verification failed: " << reason << L"\n";
        return 12;
    }
    DWORD mode = PIPE_READMODE_BYTE;
    if (!SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
        CloseHandle(pipe);
        return 13;
    }
    std::string response;
    const bool ok = WriteAll(pipe, request) && ReadLine(pipe, response);
    CloseHandle(pipe);
    if (!ok || response.empty()) {
        std::cerr << "Native service did not return a complete response.\n";
        return 14;
    }
    std::cout << response << "\n";
    return 0;
}
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 2 && _wcsicmp(argv[1], L"--status") == 0) return RunClient("MAV1 STATUS");
    if (argc == 3 && _wcsicmp(argv[1], L"--verify-authenticode") == 0) {
        std::string utf8;
        if (!WideToUtf8(argv[2], utf8)) return 20;
        const std::string encoded = Base64(utf8);
        if (encoded.empty()) return 21;
        return RunClient("MAV1 VERIFY_AUTHENTICODE " + encoded);
    }
    std::wcerr << L"Usage: MarshProtectionClient.exe --status | --verify-authenticode <absolute-local-file-path>\n";
    return 2;
}
