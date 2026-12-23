#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winsvc.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <atomic>
#include <cwchar>
#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <iterator>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Wintrust.lib")

namespace {
constexpr wchar_t kServiceName[] = L"MarshProtectionService";
constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\MarshAV_IPC";
constexpr char kVersion[] = "0.5.11";
constexpr size_t kMaxRequestBytes = 16384;
constexpr DWORD kMaxAuthenticodeFileBytes = 1024u * 1024u * 1024u;
constexpr DWORD kPipeIoTimeoutMs = 10000;

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status{};
std::mutex g_statusMutex;
HANDLE g_stopEvent = nullptr;
HANDLE g_activePipe = INVALID_HANDLE_VALUE;
std::mutex g_pipeMutex;
std::atomic<bool> g_stopping{ false };

// Used by PipeServer before its definition below.
void ReportStatus(DWORD state, DWORD win32ExitCode = NO_ERROR, DWORD waitHint = 0);

std::string JsonEscape(const std::string& input) {
    std::ostringstream out;
    for (unsigned char c : input) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) {
                out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<unsigned int>(c) << std::dec;
            } else out << static_cast<char>(c);
        }
    }
    return out.str();
}

std::string WideToUtf8(const std::wstring& value) {
    if (value.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(), needed, nullptr, nullptr)) return {};
    return result;
}

bool Utf8ToWide(const std::string& value, std::wstring& output) {
    if (value.empty() || value.size() > 8192) return false;
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (needed <= 0 || needed > 4096) return false;
    output.resize(static_cast<size_t>(needed));
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), output.data(), needed) == needed;
}

std::string ErrorJson(const char* code, const char* message) {
    return std::string("{\"ok\":false,\"errorCode\":\"") + JsonEscape(code) + "\",\"error\":\"" + JsonEscape(message) + "\"}";
}

bool DecodeBase64Path(const std::string& encoded, std::wstring& path) {
    if (encoded.empty() || encoded.size() > 12000) return false;
    DWORD required = 0;
    if (!CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, nullptr, &required, nullptr, nullptr)) return false;
    if (required == 0 || required > 8192) return false;
    std::vector<BYTE> bytes(required);
    if (!CryptStringToBinaryA(encoded.c_str(), static_cast<DWORD>(encoded.size()), CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, bytes.data(), &required, nullptr, nullptr)) return false;
    return Utf8ToWide(std::string(reinterpret_cast<const char*>(bytes.data()), required), path);
}

bool CanonicalLocalFile(const std::wstring& supplied, std::wstring& canonical, std::string& reason) {
    if (supplied.size() < 3 || supplied.size() > 4096 || supplied[1] != L':' || (supplied[2] != L'\\' && supplied[2] != L'/')) {
        reason = "Only absolute local drive paths are accepted.";
        return false;
    }
    if (supplied.rfind(L"\\\\", 0) == 0 || supplied.rfind(L"\\?\\", 0) == 0 || supplied.rfind(L"\\.\\", 0) == 0) {
        reason = "UNC and device paths are not accepted.";
        return false;
    }
    if (supplied.find(L'\0') != std::wstring::npos || supplied.find_first_of(L"*?\r\n\t") != std::wstring::npos || supplied.find(L':', 2) != std::wstring::npos) {
        reason = "The file path contains unsupported characters or an alternate data stream.";
        return false;
    }
    wchar_t buffer[32768]{};
    const DWORD n = GetFullPathNameW(supplied.c_str(), static_cast<DWORD>(std::size(buffer)), buffer, nullptr);
    if (n == 0 || n >= std::size(buffer)) {
        reason = "The file path could not be normalized.";
        return false;
    }
    canonical.assign(buffer, n);
    const DWORD attributes = GetFileAttributesW(canonical.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        reason = "The file does not exist or cannot be accessed.";
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        reason = "Directories cannot be verified as files.";
        return false;
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        reason = "Reparse-point files are not accepted by this service endpoint.";
        return false;
    }
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(canonical.c_str(), GetFileExInfoStandard, &data)) {
        reason = "File metadata could not be read.";
        return false;
    }
    const ULONGLONG size = (static_cast<ULONGLONG>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    if (size > kMaxAuthenticodeFileBytes) {
        reason = "File exceeds the 1 GiB signature-verification size limit.";
        return false;
    }
    return true;
}

std::string HexBytes(const BYTE* bytes, DWORD length) {
    std::ostringstream out;
    out << std::uppercase << std::hex << std::setfill('0');
    for (DWORD i = 0; i < length; ++i) out << std::setw(2) << static_cast<unsigned int>(bytes[i]);
    return out.str();
}

void ReadSignerEvidence(const std::wstring& filePath, std::string& thumbprint, std::string& subject) {
    HCERTSTORE store = nullptr;
    HCRYPTMSG message = nullptr;
    DWORD encoding = 0, content = 0, format = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, filePath.c_str(),
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &content, &format, &store, &message, nullptr)) return;

    DWORD signerBytes = 0;
    if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerBytes) && signerBytes > 0 && signerBytes <= 1024 * 1024) {
        std::vector<BYTE> signerBuffer(signerBytes);
        if (CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, signerBuffer.data(), &signerBytes)) {
            const auto* signer = reinterpret_cast<const CMSG_SIGNER_INFO*>(signerBuffer.data());
            CERT_INFO search{};
            search.Issuer = signer->Issuer;
            search.SerialNumber = signer->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(store, encoding, 0, CERT_FIND_SUBJECT_CERT, &search, nullptr);
            if (cert) {
                DWORD hashBytes = 0;
                if (CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, nullptr, &hashBytes) && hashBytes == 20) {
                    std::vector<BYTE> hash(hashBytes);
                    if (CertGetCertificateContextProperty(cert, CERT_SHA1_HASH_PROP_ID, hash.data(), &hashBytes)) thumbprint = HexBytes(hash.data(), hashBytes);
                }
                const DWORD nameChars = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
                if (nameChars > 1 && nameChars <= 4096) {
                    std::wstring name(nameChars, L'\0');
                    const DWORD copied = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name.data(), nameChars);
                    if (copied > 1) {
                        name.resize(copied - 1);
                        subject = WideToUtf8(name);
                    }
                }
                CertFreeCertificateContext(cert);
            }
        }
    }
    if (message) CryptMsgClose(message);
    if (store) CertCloseStore(store, 0);
}

std::string VerifyAuthenticode(const std::string& encodedPath) {
    std::wstring supplied;
    if (!DecodeBase64Path(encodedPath, supplied)) return ErrorJson("INVALID_PATH_ENCODING", "The supplied path was not valid bounded UTF-8 base64.");
    std::wstring canonical;
    std::string reason;
    if (!CanonicalLocalFile(supplied, canonical, reason)) return ErrorJson("INVALID_FILE", reason.c_str());

    // Keep a read-only handle open without write/delete sharing while WVT and
    // embedded signer extraction run. This prevents a path replacement between
    // trust verification and thumbprint extraction (a security-relevant TOCTOU).
    HANDLE stableFile = CreateFileW(canonical.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (stableFile == INVALID_HANDLE_VALUE) return ErrorJson("FILE_LOCK_FAILED", "The file could not be opened with stable read-only sharing.");
    BY_HANDLE_FILE_INFORMATION stableInfo{};
    LARGE_INTEGER stableSize{};
    if (!GetFileInformationByHandle(stableFile, &stableInfo) ||
        (stableInfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !GetFileSizeEx(stableFile, &stableSize) || stableSize.QuadPart < 0 ||
        static_cast<ULONGLONG>(stableSize.QuadPart) > kMaxAuthenticodeFileBytes) {
        CloseHandle(stableFile);
        return ErrorJson("UNSAFE_FILE", "The opened file is a directory, reparse point, unreadable, or exceeds the size limit.");
    }

    // Resolve the final file path from the locked handle so a parent junction
    // substitution cannot make WVT inspect a different file than the handle.
    const DWORD finalChars = GetFinalPathNameByHandleW(stableFile, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (finalChars == 0 || finalChars > 32768) {
        CloseHandle(stableFile);
        return ErrorJson("FINAL_PATH_FAILED", "The opened file's final local path could not be resolved.");
    }
    std::wstring finalPath(static_cast<size_t>(finalChars), L'\0');
    const DWORD finalWritten = GetFinalPathNameByHandleW(stableFile, finalPath.data(), finalChars, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (finalWritten == 0 || finalWritten >= finalChars) {
        CloseHandle(stableFile);
        return ErrorJson("FINAL_PATH_FAILED", "The opened file's final local path could not be resolved.");
    }
    finalPath.resize(finalWritten);
    if (finalPath.size() < 7 || finalPath.compare(0, 4, L"\\\\?\\") != 0 ||
        !((finalPath[4] >= L'A' && finalPath[4] <= L'Z') || (finalPath[4] >= L'a' && finalPath[4] <= L'z')) ||
        finalPath[5] != L':' || finalPath[6] != L'\\') {
        CloseHandle(stableFile);
        return ErrorJson("NON_LOCAL_FINAL_PATH", "Only files resolving to a local drive path are accepted.");
    }
    canonical.assign(finalPath.begin() + 4, finalPath.end());

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = canonical.c_str();

    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &fileInfo;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    trust.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_CACHE_ONLY_URL_RETRIEVAL;
    trust.dwUIContext = WTD_UICONTEXT_EXECUTE;

    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG trustResult = WinVerifyTrust(nullptr, &policy, &trust);
    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &policy, &trust);

    std::string thumbprint, subject;
    if (trustResult == ERROR_SUCCESS) ReadSignerEvidence(canonical, thumbprint, subject);
    CloseHandle(stableFile);

    std::ostringstream out;
    out << "{\"ok\":true,\"status\":\"" << (trustResult == ERROR_SUCCESS ? "Valid" : "NotTrusted")
        << "\",\"thumbprint\":\"" << JsonEscape(thumbprint)
        << "\",\"subject\":\"" << JsonEscape(subject)
        << "\",\"trustStatus\":" << static_cast<unsigned long>(trustResult)
        << ",\"method\":\"WinVerifyTrust\",\"revocationPolicy\":\"cached-chain-excluding-root\",\"path\":\"" << JsonEscape(WideToUtf8(canonical)) << "\"}";
    return out.str();
}

std::string Dispatch(const std::string& request) {
    if (request == "MAV1 STATUS") {
        return std::string("{\"ok\":true,\"service\":\"MarshProtectionService\",\"version\":\"") + kVersion +
            "\",\"state\":\"running\",\"capabilities\":[\"named-pipe\",\"winverifytrust-authenticode\",\"read-only-ipc\"]}";
    }
    constexpr char verifyPrefix[] = "MAV1 VERIFY_AUTHENTICODE ";
    if (request.rfind(verifyPrefix, 0) == 0) return VerifyAuthenticode(request.substr(sizeof(verifyPrefix) - 1));
    return ErrorJson("UNSUPPORTED_COMMAND", "The requested service command is not supported.");
}

bool Transfer(HANDLE pipe, bool writeOperation, void* buffer, DWORD length, DWORD& transferred) {
    OVERLAPPED operation{};
    operation.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!operation.hEvent) return false;
    DWORD immediate = 0;
    BOOL started = writeOperation
        ? WriteFile(pipe, buffer, length, &immediate, &operation)
        : ReadFile(pipe, buffer, length, &immediate, &operation);
    if (started) {
        transferred = immediate;
        CloseHandle(operation.hEvent);
        return transferred > 0;
    }
    const DWORD error = GetLastError();
    if (error != ERROR_IO_PENDING) { CloseHandle(operation.hEvent); return false; }
    HANDLE waits[] = { g_stopEvent, operation.hEvent };
    const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, kPipeIoTimeoutMs);
    if (wait != WAIT_OBJECT_0 + 1) {
        CancelIoEx(pipe, &operation);
        WaitForSingleObject(operation.hEvent, INFINITE);
        DWORD ignored = 0;
        GetOverlappedResult(pipe, &operation, &ignored, FALSE);
        CloseHandle(operation.hEvent);
        return false;
    }
    const BOOL complete = GetOverlappedResult(pipe, &operation, &transferred, FALSE);
    CloseHandle(operation.hEvent);
    return complete && transferred > 0;
}

bool ReadRequest(HANDLE pipe, std::string& request) {
    request.clear();
    char chunk[512];
    while (request.size() < kMaxRequestBytes && !g_stopping.load()) {
        DWORD count = 0;
        if (!Transfer(pipe, false, chunk, sizeof(chunk), count)) return false;
        for (DWORD i = 0; i < count; ++i) {
            if (chunk[i] == '\n') return true;
            if (chunk[i] != '\r') request.push_back(chunk[i]);
            if (request.size() > kMaxRequestBytes) return false;
        }
    }
    return false;
}

bool WriteResponse(HANDLE pipe, const std::string& response) {
    std::string line = response + "\n";
    size_t offset = 0;
    while (offset < line.size() && !g_stopping.load()) {
        DWORD count = 0;
        const DWORD remaining = static_cast<DWORD>(std::min<size_t>(line.size() - offset, 8192));
        if (!Transfer(pipe, true, line.data() + offset, remaining, count)) return false;
        offset += count;
    }
    return offset == line.size();
}

void SetActivePipe(HANDLE pipe) {
    std::lock_guard<std::mutex> lock(g_pipeMutex);
    g_activePipe = pipe;
}

void CancelActivePipe() {
    std::lock_guard<std::mutex> lock(g_pipeMutex);
    if (g_activePipe != INVALID_HANDLE_VALUE) CancelIoEx(g_activePipe, nullptr);
}

DWORD PipeServer() {
    bool readyReported = false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    // Only SYSTEM, local Administrators and interactive local users can connect.
    // The endpoint exposes read-only status and signature verification, never quarantine or arbitrary execution.
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
        L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)", SDDL_REVISION_1, &descriptor, nullptr)) return GetLastError();
    SECURITY_ATTRIBUTES attributes{};
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = descriptor;

    while (!g_stopping.load()) {
        HANDLE pipe = CreateNamedPipeW(kPipeName,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 8192, 8192, 0, &attributes);
        if (pipe == INVALID_HANDLE_VALUE) {
            const DWORD pipeError = GetLastError();
            if (!g_stopping.load()) {
                if (descriptor) LocalFree(descriptor);
                return pipeError == NO_ERROR ? ERROR_GEN_FAILURE : pipeError;
            }
            break;
        }
        SetActivePipe(pipe);

        OVERLAPPED connect{};
        connect.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!connect.hEvent) {
            const DWORD eventError = GetLastError();
            DisconnectNamedPipe(pipe);
            SetActivePipe(INVALID_HANDLE_VALUE);
            CloseHandle(pipe);
            if (descriptor) LocalFree(descriptor);
            return eventError == NO_ERROR ? ERROR_NOT_ENOUGH_MEMORY : eventError;
        }

        // The first pipe instance now exists and is available to local clients.
        // Do not report RUNNING before this readiness point.
        if (!readyReported) {
            ReportStatus(SERVICE_RUNNING);
            readyReported = true;
        }

        BOOL connected = ConnectNamedPipe(pipe, &connect);
        if (!connected) {
            const DWORD error = GetLastError();
            if (error == ERROR_PIPE_CONNECTED) connected = TRUE;
            else if (error == ERROR_IO_PENDING) {
                HANDLE waits[] = { g_stopEvent, connect.hEvent };
                const DWORD wait = WaitForMultipleObjects(2, waits, FALSE, 15000);
                if (wait == WAIT_OBJECT_0 + 1) {
                    DWORD ignored = 0;
                    connected = GetOverlappedResult(pipe, &connect, &ignored, FALSE);
                } else {
                    CancelIoEx(pipe, &connect);
                    WaitForSingleObject(connect.hEvent, INFINITE);
                    DWORD ignored = 0;
                    GetOverlappedResult(pipe, &connect, &ignored, FALSE);
                }
            }
        }
        CloseHandle(connect.hEvent);

        if (connected && !g_stopping.load()) {
            std::string request;
            if (ReadRequest(pipe, request) && !g_stopping.load()) WriteResponse(pipe, Dispatch(request));
        }
        DisconnectNamedPipe(pipe);
        SetActivePipe(INVALID_HANDLE_VALUE);
        CloseHandle(pipe);
    }
    SetActivePipe(INVALID_HANDLE_VALUE);
    if (descriptor) LocalFree(descriptor);
    return NO_ERROR;
}

void WINAPI ServiceControl(DWORD control) {
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        g_stopping.store(true);
        if (g_statusHandle) {
            std::lock_guard<std::mutex> lock(g_statusMutex);
            g_status.dwCurrentState = SERVICE_STOP_PENDING;
            g_status.dwControlsAccepted = 0;
            g_status.dwWaitHint = 5000;
            g_status.dwCheckPoint = 1;
            SetServiceStatus(g_statusHandle, &g_status);
        }
        if (g_stopEvent) SetEvent(g_stopEvent);
        CancelActivePipe();
    } else if (control == SERVICE_CONTROL_INTERROGATE && g_statusHandle) {
        std::lock_guard<std::mutex> lock(g_statusMutex);
        SetServiceStatus(g_statusHandle, &g_status);
    }
}

void ReportStatus(DWORD state, DWORD win32ExitCode, DWORD waitHint) {
    static DWORD checkpoint = 1;
    std::lock_guard<std::mutex> lock(g_statusMutex);
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = win32ExitCode;
    g_status.dwWaitHint = waitHint;
    g_status.dwControlsAccepted = (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    if (g_statusHandle) SetServiceStatus(g_statusHandle, &g_status);
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerW(kServiceName, ServiceControl);
    if (!g_statusHandle) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) { ReportStatus(SERVICE_STOPPED, GetLastError()); return; }
    g_stopping.store(false);
    const DWORD pipeResult = PipeServer();
    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    ReportStatus(SERVICE_STOPPED, pipeResult);
}


} // namespace

int wmain() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) return static_cast<int>(GetLastError());
    return 0;
}
