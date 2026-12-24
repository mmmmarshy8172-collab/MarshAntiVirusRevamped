'use strict';
// Cross-platform static package check. Live SCM, pipe ACL and WinVerifyTrust tests run on Windows.
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const required = [
  'native-service/CMakeLists.txt',
  'native-service/src/service.cpp',
  'native-service/src/client.cpp',
  'native-service/install-service.bat',
  'native-service/install-service.ps1',
  'native-service/rollback-service-files.ps1',
  'native-service/tests/rollback-service-files.test.ps1',
  'native-service/uninstall-service.bat',
  'native-service/test-native-service.ps1',
  'native-service/remove-service.ps1',
  'build/installer.nsh',
  'engine/nativeServiceClient.js',
  'engine/platformSecurity.js',
  'engine/driverAudit.js'
];
for (const file of required) {
  const target = path.join(root, file);
  if (!fs.existsSync(target) || fs.statSync(target).size < 100) {
    console.error('Missing or incomplete native service source:', file);
    process.exit(1);
  }
}
const source = fs.readFileSync(path.join(root, 'native-service/src/service.cpp'), 'utf8');
const client = fs.readFileSync(path.join(root, 'native-service/src/client.cpp'), 'utf8');
const cmake = fs.readFileSync(path.join(root, 'native-service/CMakeLists.txt'), 'utf8');
if (!cmake.includes('target_link_libraries(MarshProtectionService PRIVATE Advapi32 Crypt32 Wintrust)') || cmake.includes('Softpub') || sourceHasSoftpubLibrary()) {
  console.error('WinVerifyTrust must link Wintrust.lib only; Softpub.h is a header, not an import library.');
  process.exit(1);
}
function sourceHasSoftpubLibrary() { return fs.readFileSync(path.join(root, 'native-service/src/service.cpp'), 'utf8').includes('Softpub.lib'); }
for (const marker of ['StartServiceCtrlDispatcherW', 'RegisterServiceCtrlHandlerW', 'CreateNamedPipeW', 'PIPE_REJECT_REMOTE_CLIENTS', 'WinVerifyTrust', 'WTD_CACHE_ONLY_URL_RETRIEVAL', 'FILE_SHARE_READ', 'FILE_FLAG_OPEN_REPARSE_POINT', 'GetFinalPathNameByHandleW', 'NON_LOCAL_FINAL_PATH', 'UNSUPPORTED_COMMAND', 'if (!connect.hEvent)', 'ERROR_NOT_ENOUGH_MEMORY']) {
  if (!source.includes(marker)) {
    console.error('Native service source is missing a required security marker:', marker);
    process.exit(1);
  }
}
for (const marker of ['GetNamedPipeServerProcessId', 'QueryServiceStatusEx', 'QueryServiceConfigW', 'SERVICE_WIN32_OWN_PROCESS', 'NT AUTHORITY\\\\LocalService']) {
  if (!client.includes(marker)) { console.error('Native client is missing server authentication:', marker); process.exit(1); }
}
const installer = fs.readFileSync(path.join(root, 'native-service/install-service.bat'), 'utf8');
if (!installer.includes('install-service.ps1') || !installer.includes('%ERRORLEVEL%') || !installer.includes('exit /b %RESULT%')) {
  console.error('Native service batch installer must delegate to PowerShell and propagate its exit code.');
  process.exit(1);
}
const uninstall = fs.readFileSync(path.join(root, 'native-service/uninstall-service.bat'), 'utf8');
const removeScript = fs.readFileSync(path.join(root, 'native-service/remove-service.ps1'), 'utf8');
if (!uninstall.includes('EXPECTED_SOURCE=%ProgramFiles%\\MarshAntiVirus\\resources\\native-service') || !uninstall.includes('remove-service.ps1') || !removeScript.includes('ServiceControllerStatus]::Stopped') || !removeScript.includes('Remove-Item')) {
  console.error('Native service uninstall must only run from the protected Program Files install and wait for a clean stop.');
  process.exit(1);
}
const installScript = fs.readFileSync(path.join(root, 'native-service/install-service.ps1'), 'utf8');
if (!installScript.includes('$EXPECTED_SOURCE') || !installScript.includes('ProgramW6432') || !installScript.includes('NT AUTHORITY\\LocalService') || !installScript.includes('--status') || !installScript.includes("$status.version -ne '0.5.11'") || !installScript.includes("'binPath='") || !installScript.includes("'obj='") || !installScript.includes("'start='")) { console.error('Automatic service installer must verify protected Program Files binaries and an authenticated 0.5.11 service handshake.'); process.exit(1); }
if (!installScript.includes("'sdset', $serviceName, $serviceSddl") || !installScript.includes("(A;;CCLCRC;;;AU)")) { console.error('Service installer must restrict standard users to read-only SCM access.'); process.exit(1); }
const rollbackHelper = fs.readFileSync(path.join(root, 'native-service/rollback-service-files.ps1'), 'utf8');
const rollbackTest = fs.readFileSync(path.join(root, 'native-service/tests/rollback-service-files.test.ps1'), 'utf8');
if (!installScript.includes('New-MarshServiceFileBackup') || !installScript.includes('Restore-MarshServiceFiles') || !installScript.includes('serviceWasPresent') || !installScript.includes('serviceWasRunning') || !installScript.includes('Rollback backup retained') || !installScript.includes('$backupReady -or $serviceCreated')) {
  console.error('Native installer must back up existing binaries and restore them on failed installation.');
  process.exit(1);
}
if (!rollbackHelper.includes('Sha256') || !rollbackHelper.toLowerCase().includes('integrity check failed') || !rollbackHelper.includes('Get-FileHash') || !rollbackHelper.includes('Invalid service filename') || !rollbackTest.toLowerCase().includes('tampered rollback backup') || !rollbackTest.toLowerCase().includes('path traversal filename')) {
  console.error('Native rollback helper and tests must verify backup integrity and reject unsafe filenames.');
  process.exit(1);
}
const nativeSmoke = fs.readFileSync(path.join(root, 'native-service/test-native-service.ps1'), 'utf8');
if (!nativeSmoke.includes('CommonSecurityDescriptor') || !nativeSmoke.includes('forbiddenControlMask') || !nativeSmoke.includes('SERVICE_QUERY_STATUS')) { console.error('Native service smoke test must verify read-only standard-user service permissions.'); process.exit(1); }
const nsisInclude = fs.readFileSync(path.join(root, 'build/installer.nsh'), 'utf8');
if (!nsisInclude.includes('customInstall') || !nsisInclude.includes('install-service.ps1') || !nsisInclude.includes('ExecWait') || !nsisInclude.includes('rollback-service-files.ps1')) { console.error('NSIS setup must invoke the automatic native service installer.'); process.exit(1); }
if (!removeScript.includes('MarshProtectionService') || !removeScript.includes('Remove-Item') || !removeScript.toLowerCase().includes('expectedsource') || !removeScript.includes('Administrator') || !nsisInclude.includes('customUnInstall') || !nsisInclude.includes('isUpdated') || !nsisInclude.includes('remove-service.ps1')) {
  console.error('NSIS uninstall hook must preserve service on update and remove it before deleting the app.');
  process.exit(1);
}
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
if (pkg.build.nsis.include !== 'build/installer.nsh' || !pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/remove-service.ps1') || !pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/install-service.ps1') || !pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/rollback-service-files.ps1')) {
  console.error('The service removal script and NSIS hook must be included in the installer.');
  process.exit(1);
}
if (pkg.version !== '0.5.11' || pkg.build.nsis.perMachine !== true || pkg.build.nsis.allowToChangeInstallationDirectory !== false || !pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/bin/MarshProtectionService.exe') || !pkg.build.fileOptions.extraResources.some(item => item.from === 'native-service/bin/MarshProtectionClient.exe')) {
  console.error('Native service build resource or package version is misconfigured.');
  process.exit(1);
}
if (/\bOpenProcess\s*\(/.test(client) || client.includes('QueryFullProcessImageNameW')) { console.error('Native client must not require interactive users to query the LocalService process object.'); process.exit(1); }
if (!client.includes('status.dwProcessId != serverPid') || !client.includes('status.dwServiceType & SERVICE_WIN32_OWN_PROCESS') || !client.includes('config->dwServiceType & SERVICE_WIN32_OWN_PROCESS')) { console.error('Native client is missing SCM PID and own-process service-type binding.'); process.exit(1); }
for (const file of ['native-service/src/service-version.rc','native-service/src/client-version.rc']) { if (!fs.existsSync(path.join(root,file))) { console.error('Missing native VERSIONINFO resource:',file); process.exit(1); } }
if (!source.includes('kVersion[] = "0.5.11"') || !cmake.includes('VERSION 0.5.11') || !fs.readFileSync(path.join(root,'native-service/src/service-version.rc'),'utf8').includes('FILEVERSION 0,5,11,0') || !fs.readFileSync(path.join(root,'native-service/src/client-version.rc'),'utf8').includes('FILEVERSION 0,5,11,0')) { console.error('Native service and Windows file metadata versions must match package version 0.5.11.'); process.exit(1); }
console.log('Native service static package checks passed. Live Windows compilation and service tests are still required.');
